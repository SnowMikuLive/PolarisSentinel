using Microsoft.ML.OnnxRuntime;

namespace PolarisSentinel.Inference;

internal static class OnnxSession
{
    public static InferenceSession Open(string modelPath, SessionOptions? sessionOptions)
    {
        if (sessionOptions is not null)
        {
            return new InferenceSession(modelPath, sessionOptions);
        }

        using var options = new SessionOptions { IntraOpNumThreads = 1 };
        options.AddSessionConfigEntry("session.intra_op.allow_spinning", "0");
        return new InferenceSession(modelPath, options);
    }
}
