
uint sqlite3VdbeReset(long *param_1)

{
  char *pcVar1;
  uint uVar2;
  ushort uVar3;
  int iVar4;
  undefined8 uVar5;
  long lVar6;
  undefined8 *puVar7;
  
  lVar6 = *param_1;
  sqlite3VdbeHalt();
  if (*(int *)((long)param_1 + 0x34) < 0) {
    if (((int)param_1[7] != 0) && ((*(ushort *)((long)param_1 + 0xce) & 3) != 0)) {
      pcVar1 = (char *)0x0;
      if (param_1[0x16] != 0) {
        pcVar1 = "%s";
      }
      sqlite3ErrorWithMsg(lVar6,(int)param_1[7],pcVar1);
    }
  }
  else {
    if ((*(long *)(lVar6 + 0x188) == 0) && (param_1[0x16] == 0)) {
      *(int *)(lVar6 + 0x50) = (int)param_1[7];
      uVar3 = *(ushort *)((long)param_1 + 0xce);
    }
    else {
      sqlite3VdbeTransferError(param_1);
      uVar3 = *(ushort *)((long)param_1 + 0xce);
    }
    if ((uVar3 >> 5 & 1) != 0) {
      *(ushort *)((long)param_1 + 0xce) = uVar3 & 0xfffc | 1;
    }
  }
  puVar7 = (undefined8 *)param_1[0x16];
  if (puVar7 == (undefined8 *)0x0) goto LAB_0103b678;
  if (lVar6 == 0) {
LAB_0103b628:
    if (sqlite3Config != 0) {
      iVar4 = (*DAT_01118580)(puVar7);
      sqlite3Stat = sqlite3Stat - iVar4;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(puVar7);
  }
  else if (*(long *)(lVar6 + 0x2f8) == 0) {
    if (*(undefined8 **)(lVar6 + 0x1e8) <= puVar7) goto LAB_0103b628;
    if (puVar7 < *(undefined8 **)(lVar6 + 0x1d8)) {
      if (puVar7 < *(undefined8 **)(lVar6 + 0x1e0)) goto LAB_0103b628;
      uVar5 = *(undefined8 *)(lVar6 + 0x1c0);
      *(undefined8 **)(lVar6 + 0x1c0) = puVar7;
      *puVar7 = uVar5;
    }
    else {
      uVar5 = *(undefined8 *)(lVar6 + 0x1d0);
      *(undefined8 **)(lVar6 + 0x1d0) = puVar7;
      *puVar7 = uVar5;
    }
  }
  else {
    measureAllocationSize(lVar6,puVar7);
  }
  param_1[0x16] = 0;
LAB_0103b678:
  uVar2 = *(uint *)(lVar6 + 0x54);
  param_1[0x15] = 0;
  *(undefined4 *)((long)param_1 + 0x24) = 0x48fa9f76;
  return uVar2 & *(uint *)(param_1 + 7);
}

