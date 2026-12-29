-- The release builder optionally includes the reviewed membership rule. The
-- base recorder remains usable with no game source access at all.
local function attachOptimizer(rule: any)
	local editor = Instance.new("ScrollingFrame")
	editor.Name = "Optimize"
	editor.Size = UDim2.new(1, 0, 1, 0)
	editor.BackgroundColor3 = bg
	editor.ScrollBarThickness = 4
	editor.ScrollBarImageColor3 = lineColor
	editor.BorderSizePixel = 0
	editor.ScrollingDirection = Enum.ScrollingDirection.Y
	editor.Visible = false
	editor.Parent = widget
	local page = block(editor, "Review", 0, 0, bg)
	local heading = label(page, "Heading", 14, 36, "Optimize scripts", 21, ink, bold)
	local back = button(page, "Back", 15, "Back", panelColor, ink)
	box(back, -76, 15, 76, 32, 1)
	local note = label(page, "Instructions", 58, 62, "", 15, secondary)
	local find = button(page, "Find", 132, "Check player scripts", blue, bg)
	local selected = button(page, "Selected", 132, "Check selection", panelColor, ink)
	local details = label(page, "Result", 188, 68, "", 15, ink, medium)
	local why = label(page, "Explanation", 264, 108, "", 14, secondary)
	local previous = label(page, "Original", 302, 84, "", 13, warm, code)
	local proposed = label(page, "Proposed", 396, 90, "", 13, good, code)
	local caution = label(page, "Caution", 500, 72, "", 14, muted)
	local confirm = button(page, "Apply", 578, "Apply this edit", blue, bg)
	local undo = button(page, "Restore", 352, "Restore previous code", lineColor, ink)

	local candidate: any = nil
	local backup: any = nil
	local busy = false
	local function arrange()
		local wide = editor.AbsoluteSize.X >= 600
		local gutter = if wide then 26 else 16
		box(page, gutter, 0, -2 * gutter, 750, 0, 1)
		box(heading, 0, 14, -80, 36, 0, 1)
		box(find, 0, 132, -4, 36, 0, 0.54)
		box(selected, 4, 132, -4, 36, 0.54, 0.46)
		box(details, 0, 177, 0, if wide then 48 else 96, 0, 1)
		why.Visible = why.Text ~= ""
		local y = if wide then 225 else 277
		box(why, 0, y, 0, if wide then 48 else 94, 0, 1)
		y += if wide then 50 else 98
		previous.Visible = candidate ~= nil
		proposed.Visible = candidate ~= nil
		caution.Visible = candidate ~= nil
		confirm.Visible = candidate ~= nil and not busy
		undo.Visible = backup ~= nil and not busy and not candidate
		if candidate then
			local h = if wide then 46 else 90
			box(previous, 0, y, 0, h, 0, 1)
			box(proposed, 0, y + h, 0, h, 0, 1)
			y += h * 2
			box(caution, 0, y, 0, if wide then 48 else 84, 0, 1)
			y += if wide then 54 else 88
			box(confirm, 0, y, 0, 36, 0, 1)
		else
			box(undo, 0, y, 0, 36, 0, 1)
		end
		editor.CanvasSize = UDim2.new(0, 0, 0, y + 58)
	end
	editor:GetPropertyChangedSignal("AbsoluteSize"):Connect(arrange)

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
		candidate = nil
		previous.Text, proposed.Text = "", ""
		details.Text, why.Text = "", ""
		if not editable() then
			details.Text = "Stop Play and disconnect any bridge first. Your game has not changed."
			arrange()
			return
		end
		busy = true
		details.Text = "Checking local scripts…"
		arrange()
		local ok = pcall(function()
			local targets = if one then game:GetService("Selection"):Get() else game:QueryDescendants("BaseScript")
			if one and #targets ~= 1 then
				details.Text = "Select one enabled player script in Explorer. Then click Check selection."
				return
			end
			local count, skipped, bytes = 0, 0, 0
			local resumeAt = os.clock()
			for i, target in ipairs(targets) do
				if i > 512 or bytes > 4 * 1024 * 1024 then
					details.Text = "Stopped at the review limit. Select one player script to check it directly."
					return
				end
				-- Large sources can consume a slice before 16 reads.
				if i % 16 == 0 or os.clock() - resumeAt >= 0.008 then
					task.wait()
					resumeAt = os.clock()
				end
				if not editor.Visible or not widget.Enabled or not editable() then
					details.Text = "Review stopped. Return to Edit mode to try again."
					return
				end
				local accessible, valid = pcall(eligible, target)
				if not accessible or not valid then
					if one then
						details.Text = "Select an enabled player script in Explorer. Scripts with restricted access are skipped."
						return
					end
					skipped += 1
					continue
				end
				local read, source = pcall(function() return ScriptEditorService:GetEditorSource(target) end)
				if not read or type(source) ~= "string" or #source > 131072 then skipped += 1 continue end
				bytes += #source
				if bytes > 4 * 1024 * 1024 then
					details.Text = "Reached the source limit. Select one player script to check it directly."
					return
				end
				count += 1
				local plan, reason = rule.find(source)
				if plan and #plan.before <= 126 and #plan.after <= 146 then
					local path = target:GetFullName()
					if #path > 100 or path:find("[^ -~]") then skipped += 1 continue end
					-- GetFullName alone cannot distinguish same-named siblings.
					local ancestors = {}
					local node = target.Parent
					while node and node ~= game do
						table.insert(ancestors, node)
						node = node.Parent
					end
					candidate = {target = target, path = path, ancestors = ancestors, old = source, new = plan.replacement}
					details.Text = path .. "  •  Line " .. plan.line
					why.Text = "Checking the object directly skips building the list. If this runs often, it may free up time to draw frames."
					previous.Text = "Before    " .. plan.before:gsub("^%s+", "")
					proposed.Text = "After     " .. plan.after:gsub("^%s+", "")
					caution.Text = "Use a saved copy. Only apply if the script can access this object and uses standard Roblox functions. Test again after this edit."
					return
				end
				if one and reason then
					details.Text = "No supported edit for this script."
					why.Text = reason
					return
				end
			end
			details.Text = string.format("No matching edit found. Checked %d scripts. Skipped %d.", count, skipped)
			why.Text = "This check only covers list searches in player scripts. Other causes of pauses need a separate review in MicroProfiler."
		end)
		if not ok then
			candidate = nil
			details.Text = "Studio could not read this selection. Check script permissions or update Studio."
		end
		busy = false
		arrange()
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
			recording = ChangeHistoryService:TryBeginRecording("ArbiterMembership", if revert then "Restore hierarchy lookup" else "Optimize hierarchy lookup")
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
		candidate, busy = nil, false
		previous.Text, proposed.Text = "", ""
		if done and verified then
			backup = if revert then nil else item
			details.Text = if revert then "Previous code restored." else "One check changed. Play the same scene again."
			why.Text = if revert then "Compare with your saved copy before publishing." else "Record again. Check the frame rate, pauses, motion and controls. Restore the code if anything feels different."
		else
			details.Text = "Could not verify the change. Review the current script and your saved copy."
			why.Text = "The script may have changed, or Studio could not start an undo step. Check permissions and preview again."
		end
		if not history then why.Text = "Studio could not confirm Undo. Compare against your saved copy before continuing." end
		arrange()
	end
	find.MouseButton1Click:Connect(function() review(false) end)
	selected.MouseButton1Click:Connect(function() review(true) end)
	confirm.MouseButton1Click:Connect(function() writeChange(false) end)
	undo.MouseButton1Click:Connect(function() writeChange(true) end)
	back.MouseButton1Click:Connect(function()
		if busy then return end
		candidate = nil
		previous.Text, proposed.Text = "", ""
		editor.Visible, scroll.Visible = false, true
	end)
	optimizeBtn.MouseButton1Click:Connect(function()
		if busy or stopProfile then return end
		scroll.Visible, editor.Visible = false, true
		note.Text = "Find scripts that build a whole list to check for one object. You’ll see the code before anything changes."
		candidate = nil
		details.Text = if not editable() then "Stop Play and disconnect any bridge before checking."
			elseif backup then "The last edit can still be restored here."
			else "Start with a recording. Then stop Play and check the scripts in your saved development copy."
		why.Text = "Only enabled player scripts are checked. This tool never lowers graphics quality or skips animation frames."
		arrange()
	end)
end
if optimizationRule then attachOptimizer(optimizationRule) end
