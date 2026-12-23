
undefined8 sqliteDefaultBusyCallback(long *param_1,int param_2)

{
  if (*(int *)((long)param_1 + 0x2dc) < param_2 * 1000 + 1000) {
    return 0;
  }
  (**(code **)(*param_1 + 0x70))(*param_1,1000000);
  return 1;
}

