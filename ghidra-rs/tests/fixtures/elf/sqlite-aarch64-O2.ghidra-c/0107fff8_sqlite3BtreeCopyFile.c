
ulong sqlite3BtreeCopyFile(long *param_1,undefined8 *param_2)

{
  long *plVar1;
  ulong uVar2;
  long lVar3;
  long lVar4;
  long local_70;
  long *plStack_68;
  undefined8 uStack_60;
  undefined8 local_58;
  undefined8 local_50;
  undefined8 *puStack_48;
  undefined8 uStack_40;
  undefined8 uStack_38;
  undefined8 local_30;
  
  plVar1 = (long *)param_1[1];
  plVar1[1] = *param_1;
  lVar3 = param_2[1];
  *(undefined8 *)(lVar3 + 8) = *param_2;
  plVar1 = *(long **)(*plVar1 + 0x48);
  lVar4 = *plVar1;
  if (lVar4 != 0) {
    local_70 = (ulong)*(uint *)(lVar3 + 0x40) * (long)*(int *)(lVar3 + 0x34);
    uVar2 = (**(code **)(lVar4 + 0x50))(plVar1,0xb,&local_70);
    if (((int)uVar2 != 0xc) && ((int)uVar2 != 0)) {
      return uVar2;
    }
  }
  local_50 = *param_2;
  local_30 = 0;
  local_70 = 0;
  uStack_60 = 0;
  uStack_38 = 0;
  uStack_40 = 0;
  local_58 = 1;
  plStack_68 = param_1;
  puStack_48 = param_2;
  sqlite3_backup_step(&local_70,0x7fffffff);
  uVar2 = sqlite3_backup_finish(&local_70);
  if ((int)uVar2 == 0) {
    *(ushort *)(param_1[1] + 0x28) = *(ushort *)(param_1[1] + 0x28) & 0xfffd;
  }
  else {
    lVar3 = *(long *)plStack_68[1];
    if (*(char *)(lVar3 + 0x10) == '\0') {
      lVar4 = *(long *)(lVar3 + 0x70);
      uVar2 = uVar2 & 0xffffffff;
      *(int *)(lVar3 + 0x84) = *(int *)(lVar3 + 0x84) + 1;
      for (; lVar4 != 0; lVar4 = *(long *)(lVar4 + 0x40)) {
        *(undefined4 *)(lVar4 + 0x18) = 1;
      }
      sqlite3PcacheTruncate(*(undefined8 *)(lVar3 + 0x118),0);
    }
  }
  return uVar2;
}

