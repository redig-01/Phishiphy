// Mirrors data-sets/tools/clean2.py so inference text matches training text 1:1
export function emailCleaner(emailText) {
    let emailCleaned = (emailText || "").toLowerCase();
    emailCleaned = emailCleaned.replace(/<[^>]+>/g, " "); // remove html tags
    emailCleaned = emailCleaned.replace(/&\w+;/g, " "); // remove html entities
    emailCleaned = emailCleaned.replace(/\{[^}]*\}/g, " "); // remove css blocks
    emailCleaned = emailCleaned.replace(/\S+@\S+/g, " "); // remove email addresses
    emailCleaned = emailCleaned.replace(/monkey\.org/g, " "); // remove nazario corpus domain
    emailCleaned = emailCleaned.replace(/[^a-z0-9]/g, " "); // keep only lowercase letters and digits
    return emailCleaned.replace(/\s+/g, " ").trim();
}

// Splits long emails into at most 2 windows (head + tail) to stay fast and avoid footer spikes
export function splitIntoChunks(cleanedText, chunkWords = 200, stride = 180, maxChunks = 2) {
    const words = (cleanedText || "").split(/\s+/).filter(Boolean);
    if (words.length <= chunkWords) {
        return words.length > 0 ? [words.join(" ")] : [""];
    }

    const head = words.slice(0, chunkWords).join(" ");
    if (maxChunks <= 1 || words.length <= 240) {
        return [head];
    }

    // grab the final window if the message is very long, otherwise start at stride
    const tailStart = words.length > chunkWords + stride
        ? words.length - chunkWords
        : stride;
    const tail = words.slice(tailStart, tailStart + chunkWords).join(" ");
    return tail && tail !== head ? [head, tail] : [head];
}
