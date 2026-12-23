
ulong sqlite3OsOpenMalloc(long param_1,undefined8 param_2,undefined8 *param_3,uint param_4,
                         undefined8 param_5)

{
  int iVar1;
  ____u8 dest;
  ulong uVar2;
  
  iVar1 = *(int *)(param_1 + 4);
  dest = (____u8)sqlite3Malloc((long)iVar1);
  if (dest == (____u8)0x0) {
    uVar2 = 7;
  }
  else {
    fastMemset(dest,0,(long)iVar1);
    uVar2 = (**(code **)(param_1 + 0x28))(param_1,param_2,dest,param_4 & 0x7f7f,param_5);
    if ((int)uVar2 != 0) {
      uVar2 = uVar2 & 0xffffffff;
      if (sqlite3Config != 0) {
        iVar1 = (*DAT_01118580)(dest);
        sqlite3Stat = sqlite3Stat - iVar1;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(dest);
      dest = (____u8)0x0;
    }
  }
  *param_3 = dest;
  return uVar2;
}

