
undefined8 gatherSelectWindowsCallback(long param_1,char *param_2)

{
  if ((*param_2 == -0x55) && ((param_2[7] & 1U) != 0)) {
    sqlite3WindowLink(*(undefined8 *)(param_1 + 0x28),*(undefined8 *)(param_2 + 0x40));
    return 0;
  }
  return 0;
}

