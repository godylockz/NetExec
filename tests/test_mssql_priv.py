from nxc.modules.mssql_priv import NXCModule, User


def test_impersonation_stops_at_first_privileged_login():
    module = NXCModule()
    module.update_priv = lambda user, exec_as: user.username == "admin"
    module.get_impersonate_users = lambda exec_as: ["admin", "later"]
    current = User("current")

    assert module.perform_impersonation_check(current) is True
    assert [user.username for user in current.grantors] == ["admin"]
    assert current.grantors[0].parent is current
