-- Hand-written type stubs for the parts of the Roblox API that
-- ArbiterPlugin.server.luau uses. The stock `luau-analyze` binary knows nothing
-- about Roblox, so `check.sh` puts these declarations in front of the plugin
-- before analysing it.
--
-- Only the APIs whose exact shape the plugin's logic depends on are typed
-- (HTTP, script editing, undo recording, plugin settings, signals). GUI objects
-- and enums stay `any`. Signatures follow luau-lsp's Roblox definitions
-- (globalTypes.PluginSecurity.d.luau), which CI also checks the plugin against;
-- keep them in step when the plugin starts using something new.
--
-- Rules for this file: no comment after code on the same line, and every
-- statement ends with `;`. check.sh joins the code onto one line so the
-- plugin's line numbers stay unchanged in the report.

type RBXScriptConnection = { Connected: boolean, Disconnect: (self: RBXScriptConnection) -> () };
type RBXScriptSignal<T...> = {
	Connect: (self: RBXScriptSignal<T...>, callback: (T...) -> ()) -> RBXScriptConnection,
	Once: (self: RBXScriptSignal<T...>, callback: (T...) -> ()) -> RBXScriptConnection,
};

type Instance = {
	Name: string,
	ClassName: string,
	Parent: Instance?,
	GetChildren: (self: Instance) -> { Instance },
	GetDescendants: (self: Instance) -> { Instance },
	FindFirstChild: (self: Instance, name: string, recursive: boolean?) -> Instance?,
	IsA: (self: Instance, className: string) -> boolean,
	GetFullName: (self: Instance) -> string,
	Destroy: (self: Instance) -> (),
	[string]: any,
};
type LuaSourceContainer = Instance;
type Player = Instance;
type ProximityPrompt = Instance;
type GuiObject = Instance;
type Frame = Instance;
type ScrollingFrame = Instance;
type TextLabel = Instance;
type TextButton = Instance;
type TextBox = Instance;
type Stats = Instance;
type Color3 = { R: number, G: number, B: number };

type Secret = { _secret: boolean };
type HttpRequestOptions = {
	Url: string,
	Method: "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "CONNECT" | "OPTIONS" | "TRACE" | "PATCH" | nil,
	Headers: { [string]: string | Secret }?,
	Body: string?,
	Compress: any?,
};
type HttpResponse = {
	Success: boolean,
	StatusCode: number,
	StatusMessage: string,
	Headers: { [string]: string },
	Body: string?,
};
type HttpService = {
	RequestAsync: (self: HttpService, options: HttpRequestOptions) -> HttpResponse,
	JSONEncode: (self: HttpService, input: any) -> string,
	JSONDecode: (self: HttpService, input: string) -> any,
	GenerateGUID: (self: HttpService, wrapInCurlyBraces: boolean?) -> string,
};
type ChangeHistoryService = {
	TryBeginRecording: (self: ChangeHistoryService, name: string, displayName: string?) -> string?,
	FinishRecording: (
		self: ChangeHistoryService,
		identifier: string,
		operation: any,
		finalOptions: { [string]: any }?
	) -> (),
};
type ScriptEditorService = {
	GetEditorSource: (self: ScriptEditorService, script: LuaSourceContainer) -> string,
	UpdateSourceAsync: (
		self: ScriptEditorService,
		script: LuaSourceContainer,
		callback: (oldSource: string) -> string?
	) -> (),
};
type LogService = { MessageOut: RBXScriptSignal<string, any> };
type Players = {
	LocalPlayer: Player?,
	GetPlayers: (self: Players) -> { Player },
};
type ProximityPromptService = { PromptTriggered: RBXScriptSignal<ProximityPrompt, Player> };
type RunService = {
	IsEdit: (self: RunService) -> boolean,
	IsServer: (self: RunService) -> boolean,
	IsClient: (self: RunService) -> boolean,
	IsStudio: (self: RunService) -> boolean,
	IsRunning: (self: RunService) -> boolean,
	IsRunMode: (self: RunService) -> boolean,
	Heartbeat: RBXScriptSignal<number>,
	GetPropertyChangedSignal: (self: RunService, property: string) -> RBXScriptSignal<>,
	[string]: any,
};
type DataModel = {
	Name: string,
	ClassName: string,
	Parent: Instance?,
	PlaceId: number,
	GetChildren: (self: Instance) -> { Instance },
	GetDescendants: (self: Instance) -> { Instance },
	FindFirstChild: (self: Instance, name: string, recursive: boolean?) -> Instance?,
	IsA: (self: Instance, className: string) -> boolean,
	GetFullName: (self: Instance) -> string,
	Destroy: (self: Instance) -> (),
	GetService: ((self: DataModel, name: "ChangeHistoryService") -> ChangeHistoryService)
		& ((self: DataModel, name: "HttpService") -> HttpService)
		& ((self: DataModel, name: "LogService") -> LogService)
		& ((self: DataModel, name: "Players") -> Players)
		& ((self: DataModel, name: "ProximityPromptService") -> ProximityPromptService)
		& ((self: DataModel, name: "RunService") -> RunService)
		& ((self: DataModel, name: "ScriptEditorService") -> ScriptEditorService)
		& ((self: DataModel, name: "Stats") -> Stats)
		& ((self: DataModel, name: string) -> Instance),
	[string]: any,
};

type PluginToolbarButton = { Click: RBXScriptSignal<>, [string]: any };
type PluginToolbar = {
	CreateButton: (
		self: PluginToolbar,
		id: string,
		tooltip: string,
		iconName: string,
		text: string?
	) -> PluginToolbarButton,
};
type Plugin = {
	CreateToolbar: (self: Plugin, name: string) -> PluginToolbar,
	CreateDockWidgetPluginGuiAsync: (self: Plugin, pluginGuiId: string, info: any) -> Instance,
	GetSetting: (self: Plugin, key: string) -> any,
	SetSetting: (self: Plugin, key: string, value: any) -> (),
	Unloading: RBXScriptSignal<>,
};
type TaskLibrary = {
	delay: (duration: number?, callback: () -> ()) -> any,
	spawn: (callback: () -> ()) -> any,
	wait: (duration: number?) -> number,
};

local game: DataModel = (nil :: any);
local workspace: Instance = (nil :: any);
local plugin: Plugin = (nil :: any);
local task: TaskLibrary = (nil :: any);
local Instance: { new: (className: string, parent: Instance?) -> Instance } = (nil :: any);
local Enum: any = nil;
local DockWidgetPluginGuiInfo: any = nil;
local UDim2: any = nil;
local Color3: any = nil;
local UDim: any = nil;
