-- Preview support is optional. Reviewed local modules never receive Studio
-- objects or write source. Keep just one recovery snapshot across reviews.
local function attachOptimizer(rules: {any})
	local editor = Instance.new("ScrollingFrame")
	editor.Name = "Optimize"
	editor.Size = UDim2.new(1, 0, 1, 0)
	editor.BackgroundColor3 = bg
	editor.ScrollBarThickness = 4
	editor.ScrollBarImageColor3 = muted
	editor.BorderSizePixel = 0
	editor.ScrollingDirection = Enum.ScrollingDirection.Y
	editor.Visible = false
	editor.Parent = widget
	local page = block(editor, "Review", 0, 0, bg)
	local heading = label(page, "Heading", 10, 36, "Speed up scripts", 21, ink, bold)
	local back = button(page, "Back", 12, "Back", panelColor, ink)
	box(back, -72, 12, 72, 32, 1)
	box(heading, 0, 10, -74, 36, 0, 1)
	local note = label(page, "Instructions", 55, 48, "", 14, secondary)
	local find = button(page, "Find", 101, "Check scripts", blue, bg)
	local selected = button(page, "Selected", 101, "Selected script", panelColor, ink)
	local headline = label(page, "Benefit", 158, 42, "", 18, ink, bold)
	local nextBtn = button(page, "Next", 158, "Next", lineColor, ink)
	local details = label(page, "Result", 190, 40, "", 13, muted, medium)
	local why = label(page, "Explanation", 224, 60, "", 15, ink)
	local caution = label(page, "Test", 282, 58, "", 14, secondary)
	local originalTitle = label(page, "OldTitle", 328, 20, "Current code", 13, warm, bold)
	local newTitle = label(page, "NewTitle", 396, 20, "Proposed code", 13, good, bold)
	local previous = label(page, "Original", 348, 72, "", 14, secondary, code)
	local proposed = label(page, "Proposed", 416, 72, "", 14, secondary, code)
	previous.TextYAlignment, proposed.TextYAlignment = Enum.TextYAlignment.Top, Enum.TextYAlignment.Top
	local confirm = button(page, "Apply", 496, "Apply this edit", blue, bg)
	local ask = button(page, "AskChange", 496, "Ask AI", panelColor, blue)
	local undo = button(page, "Restore", 360, "Restore previous code", lineColor, ink)
	local reminder = label(page, "Reminder", 560, 48, "", 13, muted)

	local candidate, backup = nil :: any, nil :: any
	local matches: {any} = {}
	local position, checked, skipped = 0, 0, 0
	local limited, busy = false, false

	local function codeHeight(text: string, width: number)
		local chars = math.max(15, math.floor(width / 7.6))
		local rows = 0
		for line in (text .. "\n"):gmatch("(.-)\n") do
			rows += math.max(1, math.ceil(#line / chars))
			if #line > chars then rows += 1 end
		end
		return rows * 17 + 6
	end
	local function arrange()
		local w = math.max(280, editor.AbsoluteSize.X - 40)
		local wide = w >= 594
		box(page, 20, 0, -40, 1800, 0, 1)
		local y = 49
		local function row(item: GuiObject, h: number)
			box(item, 0, y, 0, h, 0, 1)
			y += h + 5
		end
		row(note, wide and 32 or 65)
		box(find, 0, y, -4, 34, 0, 0.5)
		box(selected, 4, y, -4, 34, 0.5, 0.5)
		y += 46
		local show = candidate ~= nil
		for _, item in ipairs({originalTitle, newTitle, previous, proposed, caution}) do item.Visible = show end
		confirm.Visible, ask.Visible = show and not busy, show and not busy
		undo.Visible = backup ~= nil and not busy and not show
		nextBtn.Visible = show and #matches > 1 and not busy
		local h = wide and 32 or 58
		box(headline, 0, y, nextBtn.Visible and -114 or 0, h, 0, 1)
		box(nextBtn, -106, y, 106, 32, 1)
		y += h
		details.Visible = details.Text ~= ""
		if details.Visible then row(details, wide and 54 or 106) end
		row(why, wide and 42 or 90)
		if show then
			row(caution, wide and 42 or 90)
			local split = w >= 660
			local size = split and w / 2 - 10 or w
			local first, second = codeHeight(previous.Text, size), codeHeight(proposed.Text, size)
			local offset = split and -10 or 0
			local span = split and 0.5 or 1
			box(originalTitle, 0, y, offset, 22, 0, span)
			box(previous, 0, y + 25, offset, first, 0, span)
			if not split then y += 28 + first end
			local left, x = split and 0.5 or 0, split and 10 or 0
			box(newTitle, x, y, offset, 22, left, span)
			box(proposed, x, y + 25, offset, second, left, span)
			y += 34 + (split and math.max(first, second) or second)
			box(confirm, 0, y, -112, 35, 0, 1)
			box(ask, -104, y, 104, 35, 1)
			y += 40
		elseif undo.Visible then
			row(undo, 35)
		end
		row(reminder, wide and 38 or 78)
		editor.CanvasSize = UDim2.new(0, 0, 0, y + 14)
	end
	editor:GetPropertyChangedSignal("AbsoluteSize"):Connect(arrange)

	local function clear()
		table.clear(matches)
		position, checked, skipped = 0, 0, 0
		limited, candidate = false, nil
		previous.Text, proposed.Text, details.Text, caution.Text = "", "", "", ""
		reminder.Text = "Nothing changes until you choose Apply. Keep a saved copy of your game."
	end
	local function displayBlock(text: string)
		-- The applied bytes retain the original indentation and line endings.
		return (text:gsub("\r\n", "\n"):gsub("\t", "  "))
	end
	local function show(index: number)
		position, candidate = index, matches[index]
		local plan = candidate.plan
		local direct = plan.kind == "GetChildren"
		headline.Text = plan.title or "Find one object without making a list"
		why.Text = plan.why or "The script makes a list of every object to find just one. Checking the object directly can save time in busy scenes."
		local test = plan.verify or (direct and "Move the object into and out of the group. Check that it only counts direct children."
			or "Move the object between folders and out of the world. Check that it appears and disappears as before.")
		caution.Text = "After the edit  •  " .. test
		details.Text = candidate.path .. "  •  Line " .. plan.line
		previous.Text, proposed.Text = displayBlock(plan.before), displayBlock(plan.after)
		nextBtn.Text = string.format("Next  %d / %d", position, #matches)
		reminder.Text = string.format("Checked %d, skipped %d. ", checked, skipped)
			.. (limited and "Review stopped at the limit. Select one script to check it directly."
				or "Use a saved copy. Skip this edit if the script has special access rules or custom functions.")
		arrange()
	end
	-- Verify the module's proposed complete buffer agrees byte for byte with
	-- the visible hunk, at its stated line. No invisible additional edits.
	local function validPlan(old: string, plan: any)
		if type(plan.line) ~= "number" or plan.line < 1 or plan.line > 4096 or plan.line % 1 ~= 0 then return false end
		for _, text in ipairs({plan.before, plan.after}) do
			if type(text) ~= "string" or #text > 1024 or #text == 0 then return false end
			local lines = 0
			for part in (text .. "\n"):gmatch("(.-)\n") do
				lines += 1
				if lines > 12 or #part > 141 or part:gsub("\r$", ""):find("[^ -~\t]") then return false end
			end
		end
		local first = 1
		for _ = 2, plan.line do
			local at = old:find("\n", first, true)
			if not at then return false end
			first = at + 1
		end
		local stop = first + #plan.before
		return plan.before ~= plan.after and old:sub(first, stop - 1) == plan.before
			and (stop > #old or old:sub(stop, stop) == "\n" or old:sub(stop, stop + 1) == "\r\n")
			and old:sub(1, first - 1) .. plan.after .. old:sub(stop) == plan.replacement
	end
	local function editable()
		return RunService:IsStudio() and RunService:IsEdit() and not stopProfile
			and activeToken == "" and not recordingTrace
	end
	local function eligible(target: any)
		if not target or not target:IsA("BaseScript") or target.Disabled then return false end
		if not target:IsA("LocalScript") and target.RunContext ~= Enum.RunContext.Client then return false end
		local node = target
		while node and node ~= game do
			if node.Sandboxed ~= false then return false end
			node = node.Parent
		end
		return node == game
	end

	local function review(one: boolean)
		if busy then return end
		clear()
		if not editable() then
			headline.Text = "Stop Play to check your scripts"
			why.Text = "Return to Edit mode and disconnect any Studio bridge. Your game has not changed."
			arrange()
			return
		end
		busy = true
		headline.Text, why.Text = "Checking player scripts…", "You can still use Studio while Arbiter checks your scripts."
		arrange()
		local ok = pcall(function()
			local targets = one and game:GetService("Selection"):Get() or game:QueryDescendants("BaseScript")
			if one and #targets ~= 1 then
				headline.Text, why.Text = "Select one script", "In Explorer, select an enabled player script. Click Selected script to check just that one."
				return
			end
			local bytes, resumeAt = 0, os.clock()
			for i, target in ipairs(targets) do
				if i > 512 or #matches >= 20 then limited = true break end
				if i % 16 == 0 or os.clock() - resumeAt >= 0.008 then
					task.wait()
					resumeAt = os.clock()
				end
				if not editor.Visible or not widget.Enabled or not editable() then
					clear()
					headline.Text, why.Text = "Check stopped", "Return to Edit mode and start another check."
					return
				end
				local accessible, valid = pcall(eligible, target)
				if not accessible or not valid then skipped += 1 continue end
				local read, source = pcall(function() return ScriptEditorService:GetEditorSource(target) end)
				if not read or type(source) ~= "string" or #source > 131072 then skipped += 1 continue end
				bytes += #source
				if bytes > 4 * 1024 * 1024 then limited = true break end
				checked += 1
				for _, rule in ipairs(rules) do
					if #matches >= 20 then limited = true break end
					if os.clock() - resumeAt >= 0.008 then
						task.wait()
						resumeAt = os.clock()
					end
					if not editor.Visible or not widget.Enabled or not editable() then
						clear()
						headline.Text, why.Text = "Check stopped", "Return to Edit mode and start another check."
						return
					end
					local plan = rule.find(source)
					if not plan or not validPlan(source, plan) then continue end
					local path = target:GetFullName()
					if #path > 100 or path:find("[^ -~]") then skipped += 1 break end
					local ancestors = {}
					local node = target.Parent
					while node and node ~= game do
						table.insert(ancestors, node)
						node = node.Parent
					end
					table.insert(matches, {target=target, path=path, ancestors=ancestors, old=source, new=plan.replacement, plan=plan})
				end
			end
			if #matches > 0 then return end
			headline.Text = "No matching changes"
			details.Text = string.format("Checked %d, skipped %d.", checked, skipped)
			why.Text = "These checks only cover a few kinds of repeated work. Record a playtest to see where the game pauses."
			if limited then
				headline.Text, why.Text = "Reached the review limit", "Select one script in Explorer to check it directly."
			elseif checked == 0 then
				headline.Text, why.Text = "No player scripts to check", "Choose an enabled LocalScript or client Script. Check Studio permissions if you expected to see one."
			end
		end)
		busy = false
		if not ok then
			clear()
			headline.Text, why.Text = "Check stopped", "Studio could not finish reading the scripts. Check permissions and try one selection."
		end
		if #matches > 0 then show(1) else arrange() end
	end
	local function writeChange(revert: boolean)
		local item = if revert then backup else candidate
		if busy or not item or not editor.Visible or not widget.Enabled then return end
		local expected = if revert then item.new else item.old
		local wanted = if revert then item.old else item.new
		local function sameTarget()
			if not editable() or not eligible(item.target) or item.target:GetFullName() ~= item.path then return false end
			local node = item.target.Parent
			for _, ancestor in ipairs(item.ancestors) do
				if node ~= ancestor then return false end
				node = node.Parent
			end
			return node == game
		end
		busy = true
		arrange()
		local accepted = false
		local recording: string? = nil
		local done, verified = pcall(function()
			if not sameTarget() or ScriptEditorService:GetEditorSource(item.target) ~= expected then return false end
			recording = ChangeHistoryService:TryBeginRecording("ArbiterReview", if revert then "Restore player script" else "Optimize player script")
			if not recording then return false end
			ScriptEditorService:UpdateSourceAsync(item.target, function(old)
				-- The editor may retry against a concurrent edit. Never overwrite it.
				accepted = false
				if old ~= expected or not widget.Enabled or not editor.Visible or not sameTarget() then return nil end
				accepted = true
				return wanted
			end)
			-- A successful update can be followed by an unavailable
			-- editor read. Keep the recovery option in that case too.
			if accepted and not revert then backup = item end
			return accepted and ScriptEditorService:GetEditorSource(item.target) == wanted
		end)
		local history = true
		if recording then
			history = pcall(function()
				ChangeHistoryService:FinishRecording(recording :: string,
					if accepted then Enum.FinishRecordingOperation.Commit else Enum.FinishRecordingOperation.Cancel)
			end)
		end
		clear()
		busy = false
		if done and verified then
			backup = if revert then nil else item
			headline.Text = if revert then "Previous code restored" else "One change applied"
			why.Text = if revert then "Compare with your saved copy before publishing." else "Record again. Check the frame rate, pauses, motion and controls. Restore the code if anything feels different."
		else
			headline.Text = "Check the current script"
			why.Text = "Studio could not confirm this edit. Compare the script with your saved copy before trying again."
		end
		reminder.Text = "A new edit replaces the last backup. Keep your saved copy until you finish testing."
		if not history then why.Text = "Studio could not confirm Undo. Compare against your saved copy before continuing." end
		arrange()
	end
	find.MouseButton1Click:Connect(function() review(false) end)
	selected.MouseButton1Click:Connect(function() review(true) end)
	confirm.MouseButton1Click:Connect(function() writeChange(false) end)
	undo.MouseButton1Click:Connect(function() writeChange(true) end)
	nextBtn.MouseButton1Click:Connect(function()
		if not busy and #matches > 1 then show(position % #matches + 1) end
	end)
	ask.MouseButton1Click:Connect(function()
		if not busy and candidate then
			-- Only the reviewed module's fixed explanation, never script or path.
			openAdvisor(editor, why.Text)
		end
	end)
	back.MouseButton1Click:Connect(function()
		if busy then return end
		clear()
		editor.Visible, scroll.Visible = false, true
	end)
	optimizeBtn.MouseButton1Click:Connect(function()
		if busy or stopProfile then return end
		clear()
		scroll.Visible, editor.Visible = false, true
		note.Text = "Check player scripts for work the game can avoid. Read each suggestion before you decide."
		headline.Text = "Start with a saved copy"
		why.Text = "Try one change at a time. Repeat a playtest to see whether it helps. Your graphics and animation settings stay the same."
		if not editable() then
			headline.Text = "Stop Play first"
			why.Text = "Save your first run as Before. Stop Play and disconnect the Studio bridge to check scripts."
		elseif backup then
			headline.Text = "Check your last change"
			why.Text = "If the game feels different or runs slower, restore the previous code. One backup is kept while this session stays open."
		end
		arrange()
	end)
end
if optimizationRule then attachOptimizer(optimizationRule) end
