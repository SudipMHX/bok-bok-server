const ALLOWED_GHOST_SECONDS = new Set([10, 30, 60, 300]);

const ALLOWED_REACTIONS = new Set(['👍', '😂', '🔥', '❤️', '👀', '💯']);

const ALLOWED_MOODS = ['Chill', 'Chaotic', 'Deep Talk', 'Confessions', 'Focus'];

const ROOM_TEMPLATES = ['standard', 'confession', 'qa', 'game'];

const CHALLENGE_KINDS = ['Truth', 'Dare', '60s Challenge'];

const CHALLENGE_DECK = [
  { kind: 'Truth', text: 'What is the boldest text you sent this month and immediately regretted?' },
  { kind: 'Truth', text: 'What is one skill you pretend to know better than you actually do?' },
  { kind: 'Truth', text: 'If everyone in this room knew your search history today, what would surprise them?' },
  { kind: 'Truth', text: 'What is a tiny lie you told recently just to avoid an awkward plan?' },
  { kind: 'Dare', text: 'Send your next message using only emojis — no words allowed!' },
  { kind: 'Dare', text: 'Write a 2-line hype poem about the last person who messaged in this room.' },
  { kind: 'Dare', text: 'Switch your Mystery Alias right now using Shuffle and act completely new.' },
  { kind: 'Dare', text: 'Send a Ghost 10s message admitting your current snack craving.' },
  { kind: '60s Challenge', text: '60s Challenge: Everyone name your top 3 movies in one message before time runs out!' },
  { kind: '60s Challenge', text: '60s Challenge: Pitch the worst startup idea you can invent in 1 sentence.' },
  { kind: '60s Challenge', text: '60s Challenge: Type the funniest true fact you know without googling.' },
  { kind: '60s Challenge', text: '60s Challenge: Give everyone in chat a 3-word vibe check!' },
];

const ICEBREAKER_CATEGORIES = ['Fun', 'Deep', 'Quick', 'Compliment'];

const ICEBREAKER_DECK = [
  { category: 'Fun', text: "What's a harmless conspiracy theory you half-believe?" },
  { category: 'Fun', text: 'If your mood today were a weather forecast, what would it be?' },
  { category: 'Fun', text: "What's the weirdest food combo you genuinely enjoy?" },
  { category: 'Fun', text: 'Which fictional world would you survive for less than 10 minutes?' },
  { category: 'Deep', text: "What's a small habit that quietly improved your life this year?" },
  { category: 'Deep', text: 'What is something you changed your mind about recently?' },
  { category: 'Deep', text: "What's an unspoken rule everyone should follow?" },
  { category: 'Deep', text: 'What memory instantly makes you feel grounded?' },
  { category: 'Quick', text: 'Night owl or early bird — and what are you doing right now?' },
  { category: 'Quick', text: 'Last song you had on repeat?' },
  { category: 'Quick', text: 'Coffee, tea, or pure chaos?' },
  { category: 'Quick', text: 'One browser tab you refuse to close?' },
  { category: 'Compliment', text: 'Drop a genuine compliment for the next person who replies!' },
  { category: 'Compliment', text: "Share one thing you're proud of finishing lately, big or small." },
  { category: 'Compliment', text: 'Say something encouraging to whoever is lurking silently right now.' },
  { category: 'Compliment', text: 'Shout out a friend or stranger who made your week better.' },
];

module.exports = {
  ALLOWED_GHOST_SECONDS,
  ALLOWED_REACTIONS,
  ALLOWED_MOODS,
  ROOM_TEMPLATES,
  CHALLENGE_KINDS,
  CHALLENGE_DECK,
  ICEBREAKER_CATEGORIES,
  ICEBREAKER_DECK,
};
