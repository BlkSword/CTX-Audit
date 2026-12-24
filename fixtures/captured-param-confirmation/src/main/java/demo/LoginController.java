package demo;

import javax.servlet.http.HttpServletRequest;

public class LoginController {
    @PostMapping("/login")
    public String login(HttpServletRequest request) {
        String username = request.getParameter("username");
        AsyncFactory.recordLogininfor(username, "fail", "bad captcha");
        return "login";
    }
}