#!/usr/bin/env python3


class AgentLookException(Exception):
    pass


class MissingEnv(AgentLookException):
    pass


class CreateDirectoryException(AgentLookException):
    pass


class ConfigError(AgentLookException):
    pass
