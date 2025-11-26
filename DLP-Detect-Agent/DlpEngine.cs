using System.Text.RegularExpressions;
namespace DLP_Detect_Agent;

public class DlpEngine
{
    private static readonly string[] AiDomains =
        {
            "chatgpt.com",
            "claude.ai",
            "gemini.google.com",
            "bard.google.com",
            "copilot.microsoft.com",
            "perplexity.ai",
            "chat.deepseek.com"
        };
        public static DlpResult Analyze(string url)
        {
            var result = new DlpResult();

            if (string.IsNullOrWhiteSpace(url))
                return result;

            string lowerUrl = url?.ToLowerInvariant() ?? string.Empty;
            var isAi = AiDomains.Any(d => lowerUrl.Contains(d));
            result.TargetIsAiDomain = isAi;

            return result;
        }
}