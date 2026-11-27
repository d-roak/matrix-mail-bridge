//! HTML to plain text over the tokenizer alone: no tree, so no recursion however deeply the input
//! nests, and nothing is ever fetched.

use html5ever::tendril::StrTendril;
use html5ever::tokenizer::{
	BufferQueue, Tag, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts, states::RawKind,
};
use std::cell::RefCell;

const MAX_LINK: usize = 500;

#[derive(Default)]
struct Output {
	text: String,
	/// Inside an element whose content is not shown.
	hidden: Option<String>,
	/// Target and text start of the open link.
	link: Option<(String, usize)>,
}

impl Output {
	fn newline(&mut self) {
		if !self.text.is_empty() && !self.text.ends_with('\n') {
			self.text.push('\n');
		}
	}

	/// Appends the real target after a link's text, so the text cannot disguise where it goes.
	fn close_link(&mut self) {
		let Some((target, start)) = self.link.take() else {
			return;
		};
		if self.text.get(start..).is_some_and(|shown| shown.trim() != target) {
			self.text.push_str(&format!(" <{target}>"));
		}
	}

	fn tag(&mut self, tag: &Tag) -> TokenSinkResult<()> {
		let name: &str = &tag.name;
		let start = tag.kind == TagKind::StartTag;
		let raw = match name {
			"script" if start => Some(RawKind::ScriptData),
			"style" | "xmp" | "iframe" | "noembed" | "noframes" if start => Some(RawKind::Rawtext),
			"title" | "textarea" if start => Some(RawKind::Rcdata),
			_ => None,
		};
		if let Some(hidden) = &self.hidden {
			if !start && hidden == name {
				self.hidden = None;
			}
		} else if start
			&& matches!(
				name,
				"script" | "style" | "title" | "template" | "iframe" | "noembed" | "noframes"
			) {
			self.hidden = Some(name.to_owned());
		} else {
			match name {
				"br" | "p" | "div" | "tr" | "table" | "ul" | "ol" | "blockquote" | "pre" | "hr" | "h1" | "h2"
				| "h3" | "h4" | "h5" | "h6" => self.newline(),
				"li" if start => {
					self.newline();
					self.text.push_str("- ");
				}
				"td" | "th" if start && !self.text.ends_with(char::is_whitespace) => self.text.push(' '),
				"a" => {
					self.close_link();
					let target = tag
						.attrs
						.iter()
						.find(|a| &*a.name.local == "href")
						.map(|a| a.value.trim().to_owned())
						.filter(|v| {
							v.len() <= MAX_LINK && ["http://", "https://", "mailto:"].iter().any(|s| v.starts_with(s))
						});
					if start {
						self.link = target.map(|t| (t, self.text.len()));
					}
				}
				_ => {}
			}
		}
		raw.map_or(TokenSinkResult::Continue, TokenSinkResult::RawData)
	}

	fn characters(&mut self, text: &str) {
		if self.hidden.is_some() {
			return;
		}
		// Source whitespace collapses to one space, as a browser shows it.
		for c in text.chars() {
			if !c.is_ascii_whitespace() {
				self.text.push(c);
			} else if !self.text.is_empty() && !self.text.ends_with(char::is_whitespace) {
				self.text.push(' ');
			}
		}
	}
}

#[derive(Default)]
struct Sink(RefCell<Output>);

impl TokenSink for Sink {
	type Handle = ();

	fn process_token(&self, token: Token, _line: u64) -> TokenSinkResult<()> {
		let mut out = self.0.borrow_mut();
		match token {
			Token::TagToken(tag) => return out.tag(&tag),
			Token::CharacterTokens(text) => out.characters(&text),
			_ => {}
		}
		TokenSinkResult::Continue
	}
}

#[must_use]
pub fn to_text(html: &str) -> String {
	let tokenizer = Tokenizer::new(Sink::default(), TokenizerOpts::default());
	let input = BufferQueue::default();
	input.push_back(StrTendril::from(html));
	// No script ever runs, so the tokenizer never stops early.
	let _ = tokenizer.feed(&input);
	tokenizer.end();
	let mut out = tokenizer.sink.0.take();
	out.close_link();
	out.text.trim().to_owned()
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn becomes_text_without_markup_or_hidden_content() {
		let text = to_text(
			"<head><title>t</title><style>p{}</style></head><script>if(a<b)alert('</p>')</script>\
			 <p>Hi   <b>there</b></p><ul><li>one<li>two</ul><img src='http://t.test/pixel'>x &amp; y",
		);
		assert_eq!(text, "Hi there\n- one\n- two\nx & y");
	}

	#[test]
	fn links_show_their_real_target() {
		assert_eq!(
			to_text("<a href='https://evil.test/x'>https://bank.test</a>"),
			"https://bank.test <https://evil.test/x>"
		);
		assert_eq!(to_text("<a href='https://a.test'>https://a.test</a>"), "https://a.test");
		assert_eq!(to_text("<a href='javascript:alert(1)'>x</a>"), "x");
	}

	#[test]
	fn deep_nesting_is_harmless() {
		for unit in [
			"<div>",
			"<ul><li>",
			"<ul><li></x>",
			"<table><tr><td>",
			"<a href=https://a.test>",
		] {
			let html = format!("{}end", unit.repeat(20_000));
			assert!(to_text(&html).contains("end"), "{unit}");
		}
	}
}
