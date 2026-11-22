using PolarisSentinel.Core.Interfaces;

namespace PolarisSentinel.Core.Services;

public sealed class DetectionRuntimeState
{
    private readonly object _lock = new();
    private readonly IUserSettingsStore? _settings;
    private bool _heuristicEnabled;

    public DetectionRuntimeState(bool heuristicEnabled, IUserSettingsStore? settings = null)
    {
        _settings = settings;
        _heuristicEnabled = settings?.Read().HeuristicEnabled ?? heuristicEnabled;
    }

    public event Action<bool>? HeuristicChanged;

    public bool HeuristicEnabled
    {
        get
        {
            lock (_lock)
            {
                return _heuristicEnabled;
            }
        }
    }

    public bool SetHeuristicEnabled(bool enabled)
    {
        bool changed;
        lock (_lock)
        {
            changed = _heuristicEnabled != enabled;
            _heuristicEnabled = enabled;
        }

        if (changed) HeuristicChanged?.Invoke(enabled);
        _settings?.Update(s => s.HeuristicEnabled = enabled);
        return enabled;
    }
}
