
int vdbeSorterOpenTempFile(long *param_1,ulong param_2,undefined8 *param_3)

{
  int iVar1;
  int iVar2;
  ____u8 dest;
  long *plVar3;
  long lVar4;
  undefined8 local_60;
  int local_58 [2];
  long local_50;
  ulong local_48;
  
  if ((DAT_011186d8 == (code *)0x0) || (iVar1 = (*DAT_011186d8)(0xca), iVar1 == 0)) {
    lVar4 = *param_1;
    iVar1 = *(int *)(lVar4 + 4);
    dest = (____u8)sqlite3Malloc((long)iVar1);
    if (dest == (____u8)0x0) {
      local_58[0] = 7;
      *param_3 = 0;
    }
    else {
      fastMemset(dest,0,(long)iVar1);
      iVar1 = (**(code **)(lVar4 + 0x28))(lVar4,0,dest,0x101e,local_58);
      if (iVar1 == 0) {
        lVar4 = *(long *)dest;
        *param_3 = dest;
        local_58[0] = 0;
        local_60 = 0x7fff0000;
        if (lVar4 != 0) {
          (**(code **)(lVar4 + 0x50))(dest,0x12,&local_60);
        }
        if (((0 < (long)param_2) &&
            (plVar3 = (long *)*param_3, (long)param_2 <= (long)(int)param_1[0x17])) &&
           (2 < *(int *)*plVar3)) {
          local_50 = 0;
          local_58[1] = 0x1000;
          local_48 = param_2;
          (**(code **)((int *)*plVar3 + 0x14))(plVar3,6,local_58 + 1);
          (**(code **)(*plVar3 + 0x50))(plVar3,5,&local_48);
          (**(code **)(*plVar3 + 0x88))(plVar3,0,local_48 & 0xffffffff,&local_50);
          if (local_50 != 0) {
            (**(code **)(*plVar3 + 0x90))(plVar3,0);
          }
        }
      }
      else {
        if (sqlite3Config != 0) {
          iVar2 = (*DAT_01118580)(dest);
          sqlite3Stat = sqlite3Stat - iVar2;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(dest);
        *param_3 = 0;
        local_58[0] = iVar1;
      }
    }
  }
  else {
    local_58[0] = 0xd0a;
  }
  return local_58[0];
}

