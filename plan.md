
# Plan

See `chatgpt_plan.md` for a plan/spec from ChatGPT web. Do not take it as 100% authorative.
If you find something that could be done better, ask me and we can change it.

## Idea

A programming language, that is IMPOSSIBLE to reverse-engineer.

> "It basically does a bunch of random shit that somehow does what you programmed it to do."

Basically, if I dont know what exactly my program is doing under the hood, then reverse engineers don't either. It just compiles a bunch of random instructions that follow the constraints specified.

## Ideology

- A misconfiguration should not be allowed to significantly lower security
- Outside of the VM everything is untrusted
- The program only has to behave the same to the user, any other behavior is undefined.
- The developer is
