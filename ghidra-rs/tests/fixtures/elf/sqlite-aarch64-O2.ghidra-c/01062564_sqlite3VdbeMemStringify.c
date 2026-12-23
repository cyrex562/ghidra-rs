
undefined8 sqlite3VdbeMemStringify(double *param_1,uint param_2,char param_3)

{
  bool bVar1;
  ushort uVar2;
  int iVar3;
  usize uVar4;
  uint uVar5;
  double dVar6;
  long lVar7;
  long lVar8;
  long lVar9;
  ____u8 dest;
  double dVar10;
  byte local_50;
  u8 auStack_4f [7];
  ____u8 puStack_48;
  undefined4 local_40;
  ulong local_3c;
  undefined2 local_34;
  
  if (*(int *)(param_1 + 4) < 0x20) {
    iVar3 = sqlite3VdbeMemGrow(param_1,0x20,0);
    if (iVar3 != 0) {
      *(undefined1 *)((long)param_1 + 10) = 0;
      return 7;
    }
    dest = (____u8)param_1[2];
    uVar5 = (uint)*(ushort *)(param_1 + 1);
    if ((*(ushort *)(param_1 + 1) >> 2 & 1) == 0) {
LAB_010625cc:
      _local_50 = 0;
      local_40 = 0x20;
      local_3c = 0;
      local_34 = 0;
      if ((uVar5 >> 5 & 1) == 0) {
        dVar10 = *param_1;
      }
      else {
        dVar10 = (double)(long)*param_1;
      }
      puStack_48 = dest;
      sqlite3_str_appendf(dVar10,&local_50,"%!.15g");
      dest[local_3c >> 0x20] = 0;
      goto LAB_010626a8;
    }
  }
  else {
    dest = (____u8)param_1[3];
    uVar5 = *(ushort *)(param_1 + 1) & 0x2d;
    param_1[2] = (double)dest;
    *(short *)(param_1 + 1) = (short)uVar5;
    if ((uVar5 >> 2 & 1) == 0) goto LAB_010625cc;
  }
  dVar6 = *param_1;
  lVar7 = 0x1400000000;
  dVar10 = (double)-(long)dVar6;
  if (-1 < (long)dVar6) {
    dVar10 = dVar6;
  }
  local_3c._0_2_ = (ushort)(byte)local_3c;
  lVar9 = 0x14;
  do {
    lVar8 = lVar9;
    lVar7 = lVar7 + -0x100000000;
    auStack_4f[lVar8 + -1] = SUB81(dVar10,0) + (char)((ulong)dVar10 / 10) * -10 | 0x30;
    lVar9 = lVar8 + -1;
    bVar1 = 9 < (ulong)dVar10;
    dVar10 = (double)((ulong)dVar10 / 10);
  } while (bVar1);
  if ((long)dVar6 < 0) {
    lVar9 = lVar8 + -2;
    auStack_4f[(lVar7 >> 0x20) + -1] = 0x2d;
  }
  memcpyFast(dest,auStack_4f + (int)lVar9,0x15 - (long)(int)lVar9);
LAB_010626a8:
  uVar4 = strlen((c_char *)param_1[2]);
  *(uint *)((long)param_1 + 0xc) = (uint)uVar4 & 0x3fffffff;
  *(undefined1 *)((long)param_1 + 10) = 1;
  uVar2 = *(ushort *)(param_1 + 1);
  if (param_3 != '\0') {
    uVar2 = *(ushort *)(param_1 + 1) & 0xffd3;
  }
  *(ushort *)(param_1 + 1) = uVar2 | 0x202;
  if ((param_2 & 0xff) != 1) {
    sqlite3VdbeMemTranslate(param_1,param_2);
  }
  return 0;
}

