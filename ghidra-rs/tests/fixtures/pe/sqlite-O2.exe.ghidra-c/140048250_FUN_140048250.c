
void FUN_140048250(longlong param_1,int param_2,uint *param_3,longlong *param_4,uint *param_5,
                  uint param_6,uint *param_7)

{
  char *pcVar1;
  byte bVar2;
  longlong lVar3;
  ushort uVar4;
  uint uVar5;
  int iVar6;
  uint uVar7;
  longlong lVar8;
  undefined8 uVar9;
  longlong lVar10;
  int iVar11;
  ulonglong uVar12;
  uint uVar13;
  int iVar14;
  uint *puVar15;
  uint local_44;
  
  iVar11 = (int)param_4;
  if ((*(char *)(param_1 + 0xc) != '\0') || (*(int *)(param_1 + 0x14) < (int)(iVar11 + 2U))) {
    if (param_5 != (uint *)0x0) {
      FUN_1400d2d90((undefined8 *)param_5,(undefined8 *)param_3,(longlong)iVar11);
      param_3 = param_5;
    }
    if (param_6 != 0) {
      *param_3 = param_6 >> 0x18 | (param_6 & 0xff0000) >> 8 | (param_6 & 0xff00) << 8 |
                 param_6 << 0x18;
    }
    bVar2 = *(byte *)(param_1 + 0xc);
    *(byte *)(param_1 + 0xc) = bVar2 + 1;
    *(uint **)(param_1 + 0x28 + (ulonglong)bVar2 * 8) = param_3;
    *(short *)(param_1 + 0x1c + (ulonglong)bVar2 * 2) = (short)param_2;
    return;
  }
  lVar3 = *(longlong *)(param_1 + 0x70);
  lVar8 = *(longlong *)(lVar3 + 0x28);
  if (((*(byte *)(lVar3 + 0x34) & 4) == 0) || (*(uint *)(lVar8 + 0x20) < *(uint *)(lVar3 + 0x30))) {
    uVar5 = *(uint *)(lVar8 + 0x30);
    if (uVar5 != 0) goto LAB_140048336;
    if (*(uint *)(lVar8 + 0xc0) < *(uint *)(lVar8 + 0xb8)) {
      uVar5 = FUN_14002c000(lVar3);
    }
    else {
      uVar5 = FUN_14002c390(lVar3,lVar8,param_3,param_4);
    }
LAB_14004832c:
    if (uVar5 != 0) {
LAB_140048336:
      *param_7 = uVar5;
      return;
    }
  }
  else if (*(int *)(lVar8 + 0x80) != 0) {
    uVar5 = FUN_1400225b0(lVar3);
    goto LAB_14004832c;
  }
  lVar3 = *(longlong *)(param_1 + 0x50);
  uVar12 = (ulonglong)*(byte *)(param_1 + 9);
  local_44 = 0;
  uVar5 = (uint)*(ushort *)(param_1 + 0x12) + (uint)*(ushort *)(param_1 + 0x18) * 2;
  uVar4 = *(ushort *)(lVar3 + 5 + uVar12);
  uVar4 = uVar4 << 8 | uVar4 >> 8;
  uVar13 = (uint)uVar4;
  if ((uVar4 < uVar5) &&
     ((uVar7 = 0x106a8, uVar4 != 0 ||
      (uVar13 = 0x10000, *(int *)(*(longlong *)(param_1 + 0x48) + 0x38) != 0x10000)))) {
LAB_1400483f7:
    FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                  (ulonglong)uVar7);
    uVar7 = 0xb;
LAB_140048424:
    *param_7 = uVar7;
  }
  else {
    if (((*(char *)(lVar3 + 2 + uVar12) == '\0') && (*(char *)(lVar3 + 1 + uVar12) == '\0')) ||
       (uVar13 < uVar5 + 2)) {
LAB_14004844e:
      if ((int)uVar13 < (int)(uVar5 + 2 + iVar11)) {
        iVar6 = (*(int *)(param_1 + 0x14) - iVar11) + -2;
        iVar14 = 4;
        if (iVar6 < 4) {
          iVar14 = iVar6;
        }
        uVar9 = FUN_14004b1f0(param_1,iVar14);
        uVar7 = (uint)uVar9;
        if (uVar7 != 0) goto LAB_140048424;
        uVar13 = (CONCAT11(*(undefined1 *)(lVar3 + 5 + uVar12),*(undefined1 *)(lVar3 + 6 + uVar12))
                  - 1 & 0xffff) + 1;
      }
      iVar14 = uVar13 - iVar11;
      *(ushort *)(lVar3 + 5 + uVar12) = (ushort)iVar14 << 8 | (ushort)iVar14 >> 8;
    }
    else {
      lVar8 = FUN_14004b090(param_1,iVar11,&local_44);
      if (lVar8 == 0) {
        uVar7 = local_44;
        if (local_44 != 0) goto LAB_140048424;
        goto LAB_14004844e;
      }
      iVar14 = (int)lVar8 - (int)lVar3;
      uVar7 = 0x106ba;
      if (iVar14 <= (int)uVar5) goto LAB_1400483f7;
    }
    *(int *)(param_1 + 0x14) = *(int *)(param_1 + 0x14) - (iVar11 + 2U & 0xffff);
    puVar15 = (uint *)(iVar14 + lVar3);
    if (param_6 == 0) {
      FUN_1400d2d90((undefined8 *)puVar15,(undefined8 *)param_3,(longlong)iVar11);
    }
    else {
      FUN_1400d2d90((undefined8 *)(puVar15 + 1),(undefined8 *)(param_3 + 1),(longlong)(iVar11 + -4))
      ;
      *puVar15 = param_6 >> 0x18 | (param_6 & 0xff0000) >> 8 | (param_6 & 0xff00) << 8 |
                 param_6 << 0x18;
    }
    lVar8 = *(longlong *)(param_1 + 0x60);
    lVar10 = (longlong)param_2;
    FUN_1400d2ad0((undefined8 *)(lVar8 + lVar10 * 2 + 2),(undefined8 *)(lVar8 + lVar10 * 2),
                  ((ulonglong)*(ushort *)(param_1 + 0x18) - lVar10) * 2);
    *(ushort *)(lVar8 + lVar10 * 2) = (ushort)iVar14 << 8 | (ushort)iVar14 >> 8;
    *(short *)(param_1 + 0x18) = *(short *)(param_1 + 0x18) + 1;
    pcVar1 = (char *)(lVar3 + 4 + (ulonglong)*(byte *)(param_1 + 9));
    *pcVar1 = *pcVar1 + '\x01';
    if (*pcVar1 == '\0') {
      pcVar1 = (char *)(lVar3 + 3 + (ulonglong)*(byte *)(param_1 + 9));
      *pcVar1 = *pcVar1 + '\x01';
    }
    if (*(char *)(*(longlong *)(param_1 + 0x48) + 0x21) != '\0') {
      FUN_14002f6b0(param_1,param_1,(ulonglong)param_3,param_7);
      return;
    }
  }
  return;
}

