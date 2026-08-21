volatile int revforge_fixture_sink;

int revforge_fixture_leaf(int value)
{
    return value + 42;
}

int revforge_fixture_branch(int value)
{
    if (value > 0) {
        return revforge_fixture_leaf(value);
    }
    return -value;
}

int main(void)
{
    revforge_fixture_sink = revforge_fixture_branch(7);
    return 0;
}
