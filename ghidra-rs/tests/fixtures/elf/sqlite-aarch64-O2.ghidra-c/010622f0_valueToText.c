
double valueToText(double *param_1,uint param_2)

{
  bool bVar1;
  int iVar2;
  usize uVar3;
  ushort uVar4;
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
  
  uVar4 = *(ushort *)(param_1 + 1);
  if ((uVar4 & 0x12) != 0) {
    if ((uVar4 >> 0xe & 1) != 0) {
      iVar2 = *(int *)param_1 + *(int *)((long)param_1 + 0xc);
      if (iVar2 == 0 || iVar2 < 0 != SCARRY4(*(int *)param_1,*(int *)((long)param_1 + 0xc))) {
        if ((uVar4 >> 4 & 1) == 0) goto LAB_0106237c;
        iVar2 = 1;
      }
      iVar2 = sqlite3VdbeMemGrow(param_1,iVar2,1);
      if (iVar2 != 0) {
        return 0.0;
      }
      fastMemset((____u8)((long)param_1[2] + (long)*(int *)((long)param_1 + 0xc)),0,
                 (long)*(int *)param_1);
      *(int *)((long)param_1 + 0xc) = *(int *)((long)param_1 + 0xc) + *(int *)param_1;
      uVar4 = *(ushort *)(param_1 + 1) & 0xbdff;
    }
LAB_0106237c:
    *(ushort *)(param_1 + 1) = uVar4 | 2;
    if ((param_2 & 0xf7) != (uint)*(byte *)((long)param_1 + 10)) {
      sqlite3VdbeMemTranslate(param_1);
    }
    if (((((param_2 & 0xff) >> 3 & 1) != 0) && (((ulong)param_1[2] & 1) != 0)) &&
       (iVar2 = sqlite3VdbeMemMakeWriteable(param_1), iVar2 != 0)) {
      return 0.0;
    }
    if (((ulong)param_1[1] & 0x202) == 2) {
      vdbeMemAddTerminator(param_1);
    }
    goto LAB_01062530;
  }
  if (*(int *)(param_1 + 4) < 0x20) {
    iVar2 = sqlite3VdbeMemGrow(param_1,0x20,0);
    if (iVar2 != 0) {
      *(undefined1 *)((long)param_1 + 10) = 0;
      goto LAB_01062530;
    }
    dest = (____u8)param_1[2];
    uVar5 = (uint)*(ushort *)(param_1 + 1);
    if ((*(ushort *)(param_1 + 1) >> 2 & 1) == 0) goto LAB_01062418;
LAB_01062444:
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
  }
  else {
    dest = (____u8)param_1[3];
    uVar5 = uVar4 & 0x2d;
    param_1[2] = (double)dest;
    *(short *)(param_1 + 1) = (short)uVar5;
    if ((uVar5 >> 2 & 1) != 0) goto LAB_01062444;
LAB_01062418:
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
  }
  uVar3 = strlen((c_char *)param_1[2]);
  *(uint *)((long)param_1 + 0xc) = (uint)uVar3 & 0x3fffffff;
  *(undefined1 *)((long)param_1 + 10) = 1;
  *(ushort *)(param_1 + 1) = *(ushort *)(param_1 + 1) | 0x202;
  if ((param_2 & 0xff) != 1) {
    sqlite3VdbeMemTranslate(param_1,param_2);
  }
LAB_01062530:
  if ((uint)*(byte *)((long)param_1 + 10) == (param_2 & 0xf7)) {
    return param_1[2];
  }
  return 0.0;
}

