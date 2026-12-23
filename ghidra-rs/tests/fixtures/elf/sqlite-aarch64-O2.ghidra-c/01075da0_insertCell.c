
void insertCell(long param_1,int param_2,____const_u8 param_3,int param_4,____u8 param_5,int param_6
               ,int *param_7)

{
  ____u8 dest;
  ushort *src;
  uint uVar1;
  byte bVar2;
  undefined1 auVar3 [16];
  int iVar4;
  long lVar5;
  long lVar6;
  undefined8 uVar7;
  long lVar8;
  uint uVar9;
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  int local_64;
  
  if ((*(char *)(param_1 + 0xc) != '\0') || (*(int *)(param_1 + 0x14) < (int)(param_4 + 2U))) {
    if (param_5 != (____u8)0x0) {
      memcpyFast(param_5,param_3,(long)param_4);
      param_3 = param_5;
    }
    if (param_6 != 0) {
      auVar10._4_4_ = param_6;
      auVar10._0_4_ = param_6;
      auVar10._8_4_ = param_6;
      auVar10._12_4_ = param_6;
      auVar11._8_8_ = 0xfffffff8;
      auVar11._0_8_ = 0xfffffff0ffffffe8;
      auVar11 = NEON_ushl(auVar10,auVar11,4);
      *(uint *)param_3 = CONCAT13(auVar11[0xc],CONCAT12(auVar11[8],CONCAT11(auVar11[4],auVar11[0])))
      ;
    }
    bVar2 = *(byte *)(param_1 + 0xc);
    *(byte *)(param_1 + 0xc) = bVar2 + 1;
    *(____const_u8 *)(param_1 + (ulong)bVar2 * 8 + 0x28) = param_3;
    *(short *)(param_1 + (ulong)bVar2 * 2 + 0x1c) = (short)param_2;
    return;
  }
  lVar5 = *(long *)(param_1 + 0x70);
  lVar8 = *(long *)(lVar5 + 0x28);
  if (((*(ushort *)(lVar5 + 0x34) >> 2 & 1) == 0) ||
     (*(uint *)(lVar8 + 0x20) < *(uint *)(lVar5 + 0x30))) {
    iVar4 = *(int *)(lVar8 + 0x30);
    if (iVar4 != 0) goto LAB_01075ee8;
    if (*(uint *)(lVar8 + 0xc0) < *(uint *)(lVar8 + 0xb8)) {
      iVar4 = pagerWriteLargeSector();
    }
    else {
      iVar4 = pager_write();
    }
LAB_01075ed4:
    if (iVar4 != 0) {
LAB_01075ee8:
      *param_7 = iVar4;
      return;
    }
  }
  else if (*(int *)(lVar8 + 0x80) != 0) {
    iVar4 = subjournalPageIfRequired();
    goto LAB_01075ed4;
  }
  lVar8 = *(long *)(param_1 + 0x50);
  local_64 = 0;
  lVar5 = lVar8 + (ulong)*(byte *)(param_1 + 9);
  uVar1 = (uint)*(ushort *)(param_1 + 0x12) + (uint)*(ushort *)(param_1 + 0x18) * 2;
  uVar9 = (uint)(*(ushort *)(lVar5 + 5) >> 8) | (*(ushort *)(lVar5 + 5) & 0xff00ff) << 8;
  if (uVar9 < uVar1) {
    uVar7 = 0x106a8;
    if ((uVar9 == 0) && (*(int *)(*(long *)(param_1 + 0x48) + 0x38) == 0x10000)) {
      uVar9 = 0x10000;
      goto LAB_01075f44;
    }
LAB_01075fa4:
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar7,&DAT_01004379);
    iVar4 = 0xb;
LAB_01075fcc:
    *param_7 = iVar4;
  }
  else {
LAB_01075f44:
    if (((*(char *)(lVar5 + 2) == '\0') && (*(char *)(lVar5 + 1) == '\0')) || (uVar9 < uVar1 + 2)) {
LAB_01075fe8:
      if ((int)uVar9 < (int)(uVar1 + 2 + param_4)) {
        iVar4 = (*(int *)(param_1 + 0x14) - param_4) + -2;
        if (3 < iVar4) {
          iVar4 = 4;
        }
        iVar4 = defragmentPage(param_1,iVar4);
        if (iVar4 != 0) goto LAB_01075fcc;
        uVar9 = (CONCAT11(*(undefined1 *)(lVar5 + 5),*(undefined1 *)(lVar5 + 6)) - 1 & 0xffff) + 1;
      }
      uVar9 = uVar9 - param_4;
      *(ushort *)(lVar5 + 5) = (ushort)(uVar9 >> 8) & 0xff | (ushort)((uVar9 & 0xff00ff) << 8);
    }
    else {
      lVar6 = pageFindSlot(param_1,param_4,&local_64);
      if (lVar6 == 0) {
        iVar4 = local_64;
        if (local_64 != 0) goto LAB_01075fcc;
        goto LAB_01075fe8;
      }
      uVar9 = (int)lVar6 - (int)lVar8;
      if ((int)uVar9 <= (int)uVar1) {
        uVar7 = 0x106ba;
        goto LAB_01075fa4;
      }
    }
    dest = (____u8)(lVar8 + (int)uVar9);
    *(uint *)(param_1 + 0x14) = *(int *)(param_1 + 0x14) - (param_4 + 2U & 0xffff);
    if (param_6 == 0) {
      memcpyFast(dest,param_3,(long)param_4);
    }
    else {
      memcpyFast(dest + 4,param_3 + 4,(long)(param_4 + -4));
      auVar12._4_4_ = param_6;
      auVar12._0_4_ = param_6;
      auVar12._8_4_ = param_6;
      auVar12._12_4_ = param_6;
      auVar3._8_8_ = 0xfffffff8;
      auVar3._0_8_ = 0xfffffff0ffffffe8;
      auVar11 = NEON_ushl(auVar12,auVar3,4);
      *(uint *)dest = CONCAT13(auVar11[0xc],CONCAT12(auVar11[8],CONCAT11(auVar11[4],auVar11[0])));
    }
    src = (ushort *)(*(long *)(param_1 + 0x60) + (long)param_2 * 2);
    memmoveFast((____u8)(src + 1),(____u8)src,
                (long)(int)(((uint)*(ushort *)(param_1 + 0x18) - param_2) * 2));
    *src = (ushort)(uVar9 >> 8) & 0xff | (ushort)((uVar9 & 0xff00ff) << 8);
    *(short *)(param_1 + 0x18) = *(short *)(param_1 + 0x18) + 1;
    lVar5 = lVar8 + (ulong)*(byte *)(param_1 + 9);
    uVar9 = *(byte *)(lVar5 + 4) + 1;
    *(char *)(lVar5 + 4) = (char)uVar9;
    if (uVar9 >> 8 != 0) {
      lVar8 = lVar8 + (ulong)*(byte *)(param_1 + 9);
      *(char *)(lVar8 + 3) = *(char *)(lVar8 + 3) + '\x01';
    }
    if (*(char *)(*(long *)(param_1 + 0x48) + 0x21) != '\0') {
      ptrmapPutOvflPtr(param_1,param_1,param_3,param_7);
      return;
    }
  }
  return;
}

