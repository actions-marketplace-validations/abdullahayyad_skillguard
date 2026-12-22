from app import create_app


def test_search_returns_query():
    client = create_app({"TESTING": True}).test_client()
    res = client.get("/api/search?q=cats")
    assert res.status_code == 200
    assert res.get_json()["query"] == "cats"
