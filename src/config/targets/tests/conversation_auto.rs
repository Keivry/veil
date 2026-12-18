use super::*;

#[test]
fn conversation_auto_parses_as_single_segment_before_conversation() {
    assert_eq!(
        parse_spec("$conversation-auto").expect("$conversation-auto 须解析"),
        HeaderValueSpec::Template(vec![HeaderValueSegment::ConversationAuto]),
        "新解析须锁定为单个 ConversationAuto 段"
    );
    assert_ne!(
        parse_spec("$conversation-auto").expect("$conversation-auto 须解析"),
        HeaderValueSpec::Template(vec![
            HeaderValueSegment::Conversation,
            HeaderValueSegment::Literal("-auto".to_string()),
        ]),
        "旧 v0.2.4 的 Conversation + 字面 -auto 行为须有意改变"
    );
    assert_eq!(
        parse_spec("sid-$conversation-auto").expect("混排须解析"),
        HeaderValueSpec::Template(vec![
            HeaderValueSegment::Literal("sid-".to_string()),
            HeaderValueSegment::ConversationAuto,
        ])
    );
    assert_eq!(
        parse_spec("$conversation-auto-v1").expect("边界后缀须解析"),
        HeaderValueSpec::Template(vec![
            HeaderValueSegment::ConversationAuto,
            HeaderValueSegment::Literal("-v1".to_string()),
        ])
    );
    assert_eq!(
        parse_spec("$conversation-auto$$v1").expect("转义混排须解析"),
        HeaderValueSpec::Template(vec![
            HeaderValueSegment::ConversationAuto,
            HeaderValueSegment::Literal("$v1".to_string()),
        ])
    );
    assert_eq!(
        parse_spec("$$$conversation-auto").expect("前置转义须解析"),
        HeaderValueSpec::Template(vec![
            HeaderValueSegment::Literal("$".to_string()),
            HeaderValueSegment::ConversationAuto,
        ])
    );
    assert_eq!(
        parse_spec("$conversation-auto$request-id").expect("相邻插值须解析"),
        HeaderValueSpec::Template(vec![
            HeaderValueSegment::ConversationAuto,
            HeaderValueSegment::RequestId,
        ])
    );
}

#[test]
fn conversation_parsing_remains_unchanged() {
    assert_eq!(
        parse_spec("$conversation").expect("$conversation 须解析"),
        HeaderValueSpec::Template(vec![HeaderValueSegment::Conversation])
    );
    assert_eq!(
        parse_spec("sid-$conversation-$$v1").expect("既有多段须解析"),
        HeaderValueSpec::Template(vec![
            HeaderValueSegment::Literal("sid-".to_string()),
            HeaderValueSegment::Conversation,
            HeaderValueSegment::Literal("-$v1".to_string()),
        ])
    );
    for bad in ["$conversationx", "$conversation_", "$conversation_auto"] {
        let msg = parse_spec(bad).expect_err("未知形态须拒启动").to_string();
        assert!(
            msg.contains("未知插值形态"),
            "{bad} 须按未知插值拒启动：{msg}"
        );
    }
}

#[test]
fn unknown_error_lists_conversation_auto() {
    let msg = parse_spec("$foo").expect_err("未知变量须拒").to_string();
    assert!(
        msg.contains("$conversation-auto"),
        "未知插值错误须列出 $conversation-auto：{msg}"
    );
}

#[test]
fn conversation_auto_loads_end_to_end() {
    let targets = validated(
        "[llm.targets.\"8878\".headers]\n\
         x-auto = \"$conversation-auto\"\n\
         x-mixed = \"sid-$conversation-auto-$$v1\"\n\
         x-session = \"$conversation\"\n",
    )
    .expect("$conversation-auto 合法形态须加载通过");
    let headers = &targets
        .get(&TargetKey::Port(8878))
        .expect("端口目标须在")
        .headers;
    assert_eq!(
        headers.get("x-auto"),
        Some(&HeaderValueSpec::Template(vec![
            HeaderValueSegment::ConversationAuto
        ]))
    );
    assert_eq!(
        headers.get("x-mixed"),
        Some(&HeaderValueSpec::Template(vec![
            HeaderValueSegment::Literal("sid-".to_string()),
            HeaderValueSegment::ConversationAuto,
            HeaderValueSegment::Literal("-$v1".to_string()),
        ]))
    );
    assert_eq!(
        headers.get("x-session"),
        Some(&HeaderValueSpec::Template(vec![
            HeaderValueSegment::Conversation
        ]))
    );
    assert!(
        targets
            .get(&TargetKey::Port(8878))
            .expect("端口目标须在")
            .uses_conversation_auto()
    );
    let without_auto = validated("[llm.targets.\"8878\".headers]\nx-session = \"$conversation\"\n")
        .expect("仅 $conversation 须加载通过");
    assert!(
        !without_auto
            .get(&TargetKey::Port(8878))
            .expect("端口目标须在")
            .uses_conversation_auto()
    );
}
