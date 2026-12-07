package com.parallax.parallax;

import com.parallax.parallax.util.LogUtils;

import org.junit.Test;

/** A diagnostic string containing '%' must never abort a protection run. */
public class LogUtilsTest {

    @Test
    public void messagesWithoutArgumentsAreLiteral() {
        LogUtils.info("coverage=50.00%%");
        LogUtils.warn("percent % in path");
        LogUtils.error("100% literal");
        LogUtils.debug("%s is not a format when no args are passed");
    }

    @Test
    public void messagesWithArgumentsStillFormat() {
        LogUtils.info("coverage=%.2f%%", 50.0);
    }
}
