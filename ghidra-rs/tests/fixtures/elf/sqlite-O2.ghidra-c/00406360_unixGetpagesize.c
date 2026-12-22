
void unixGetpagesize(void)

{
  sysconf(0x1e);
  return;
}

