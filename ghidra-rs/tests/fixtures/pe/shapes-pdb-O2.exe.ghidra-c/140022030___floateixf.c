
undefined1 __cdecl __floateixf(float10 *param_1,uchar *param_2,ulong64 param_3)

{
  longlong lVar1;
  short sVar2;
  uint uVar3;
  ushort uVar4;
  uint uVar5;
  byte bVar6;
  byte bVar7;
  byte bVar9;
  longlong lVar8;
  ulonglong uVar10;
  ulonglong uVar11;
  uint uVar12;
  int iVar13;
  ulonglong uVar14;
  uint uVar15;
  ulonglong uVar16;
  int iVar17;
  ulonglong uVar18;
  bool bVar19;
  float10 fVar20;
  undefined8 local_e8;
  undefined8 uStack_e0;
  float10 local_d8;
  float10 local_c8;
  float10 local_b8;
  ulonglong local_a8;
  longlong local_a0;
  ulonglong local_98;
  longlong local_90;
  byte bStack_7f;
  ulonglong local_68;
  ushort uStack_60;
  
  if (param_3 == 0) {
    uVar5 = 1;
  }
  else {
    uVar4 = (short)(((int)param_3 + 7U & 0x1fff8) >> 3) - 1;
    sVar2 = 0xf;
    if (uVar4 != 0) {
      for (; uVar4 >> sVar2 == 0; sVar2 = sVar2 + -1) {
      }
    }
    uVar15 = 1 << (0x10 - ((byte)sVar2 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar5 = 0x10;
    if (uVar15 < 0x10) {
      uVar5 = uVar15;
    }
  }
  uVar5 = -uVar5 & ((ushort)(((short)((param_3 & 0xffff) >> 3) + 1) - (ushort)((param_3 & 7) == 0))
                   + uVar5) - 1;
  uVar15 = uVar5 & 0xffff;
  uVar16 = (ulonglong)(uVar15 >> 2);
  fVar20 = (float10)0;
  switch(uVar16) {
  case 0:
    break;
  case 1:
    fVar20 = (float10)*(int *)param_2;
    break;
  case 2:
    fVar20 = (float10)*(longlong *)param_2;
    break;
  case 3:
    local_a8 = *(longlong *)(param_2 + 4) << 0x20 | (ulonglong)*(uint *)param_2;
    local_a0 = *(longlong *)(param_2 + 4) >> 0x20;
    __floattixf(&local_c8,(ulong128 *)&local_a8);
    fVar20 = local_c8;
    break;
  case 4:
    local_e8 = *(undefined8 *)param_2;
    uStack_e0 = *(undefined8 *)(param_2 + 8);
    __floattixf(&local_d8,(ulong128 *)&local_e8);
    fVar20 = local_d8;
    break;
  default:
    if ((ulonglong)uVar15 == 0) {
      lVar8 = 0;
    }
    else {
      lVar1 = uVar16 * 4;
      lVar8 = 0;
      do {
        uVar16 = uVar16 - 1;
        uVar12 = *(uint *)(param_2 + uVar16 * 4) ^ *(int *)(param_2 + lVar1 + -4) >> 0x1f;
        uVar3 = 0x1f;
        if (uVar12 != 0) {
          for (; uVar12 >> uVar3 == 0; uVar3 = uVar3 - 1) {
          }
        }
        lVar8 = (ulonglong)(uVar3 ^ 0x1f) + lVar8;
      } while ((*(uint *)(param_2 + uVar16 * 4) == *(int *)(param_2 + lVar1 + -4) >> 0x1f) &&
              (uVar16 != 0));
    }
    uVar14 = ((ulonglong)uVar15 * 8 + 1) - lVar8;
    uVar16 = 0;
    if (0x42 < uVar14) {
      uVar16 = uVar14 - 0x43;
    }
    uVar14 = uVar16 >> 5;
    iVar13 = (int)uVar16;
    bVar7 = (byte)uVar16;
    if (uVar14 != 0) {
      lVar8 = 0;
      do {
        if (*(int *)(param_2 + lVar8) != 0) {
          bVar19 = true;
          goto LAB_1400221eb;
        }
        lVar8 = lVar8 + 4;
      } while (uVar14 * 4 != lVar8);
    }
    bVar19 = (*(uint *)(param_2 + uVar14 * 4) & ~(-1 << (bVar7 & 0x1f))) != 0;
LAB_1400221eb:
    if ((short)uVar5 == 0) {
      param_2 = (uchar *)0x1;
    }
    uVar18 = uVar16 >> 3;
    bVar9 = (byte)(*(ushort *)(param_2 + uVar18 + 7) >> 8);
    bVar6 = bVar7 & 7;
    local_98 = ((ulonglong)
                CONCAT16(param_2[uVar18 + 6],
                         CONCAT24(*(undefined2 *)(param_2 + uVar18 + 4),
                                  *(undefined4 *)(param_2 + uVar18))) |
               (ulonglong)*(ushort *)(param_2 + uVar18 + 7) << 0x38) >> bVar6 |
               (ulonglong)bVar9 << 0x40 - bVar6;
    uVar14 = (ulonglong)(bVar9 >> bVar6);
    if (5 < bVar6) {
      bVar6 = 0x43 - (bVar7 + 3 & 7);
      uVar10 = (ulonglong)param_2[uVar18 + 9] << (bVar6 & 0x3f);
      uVar11 = uVar10;
      uVar18 = 0L << (bVar6 & 0x3f) | (ulonglong)(param_2[uVar18 + 9] >> 0x40 - (bVar6 & 0x3f));
      if ((bVar6 & 0x40) != 0) {
        uVar11 = 0;
        uVar18 = uVar10;
      }
      uVar14 = uVar14 | uVar18;
      local_98 = local_98 | uVar11;
    }
    local_98 = bVar19 | local_98;
    local_90 = (longlong)(uVar14 << 0x3d) >> 0x3d;
    __floattixf(&local_b8,(ulong128 *)&local_98);
    uStack_60 = (ushort)((unkuint10)local_b8 >> 0x40);
    local_68 = SUB108(local_b8,0);
    uVar14 = (ulonglong)(uStack_60 & 0x7fff);
    fVar20 = local_b8;
    if (uVar14 < 0x8000 && (ulonglong)(0x7fffffffffffffff < local_68) <= 0x7fff - uVar14) {
      uVar5 = uStack_60 & 0x7fff;
      if ((uStack_60 & 0x7fff) == 0) {
        lVar8 = 0x3f;
        if (local_68 * 2 != 0) {
          for (; local_68 * 2 >> lVar8 == 0; lVar8 = lVar8 + -1) {
          }
        }
        uVar14 = (ulonglong)uStack_60 * 2 - ((longlong)local_68 >> 0x3f) & 0xffff;
        lVar1 = 0x3f;
        if (uVar14 != 0) {
          for (; uVar14 >> lVar1 == 0; lVar1 = lVar1 + -1) {
          }
        }
        uVar5 = (uint)lVar1 ^ 0x3f;
        if (uVar14 == 0) {
          uVar5 = ((uint)lVar8 ^ 0x3f) + 0x40;
        }
        uVar5 = 0x40 - uVar5;
      }
      if ((int)(0x7ffe - uVar5) < iVar13) {
        bStack_7f = (byte)((unkuint10)local_b8 >> 0x48);
        fVar20 = (float10)INFINITY;
        if ((bStack_7f & 0x80) != 0) {
          fVar20 = (float10)-INFINITY;
        }
      }
      else {
        iVar17 = uVar5 + iVar13;
        if (iVar17 == 0 || SCARRY4(uVar5,iVar13) != iVar17 < 0) {
          uVar14 = (ulonglong)uStack_60 << (bVar7 & 0x3f) | local_68 >> 0x40 - (bVar7 & 0x3f);
          local_68 = local_68 << (bVar7 & 0x3f);
          if ((uVar16 & 0x40) == 0) {
            uVar16 = local_68;
          }
          else {
            uVar16 = 0;
            uVar14 = local_68;
          }
          fVar20 = (float10)CONCAT28(uStack_60 & 0x8000 | (ushort)uVar14,uVar16);
        }
        else if ((int)uVar5 < 1) {
          bVar7 = 1 - (char)uVar5;
          lVar8 = 0;
          if ((bVar7 & 0x40) == 0) {
            lVar8 = local_68 << (bVar7 & 0x3f);
          }
          fVar20 = (float10)CONCAT28((ushort)iVar17 | uStack_60 & 0x8000,lVar8);
        }
        else {
          fVar20 = (float10)CONCAT28(uStack_60 + (short)uVar16,local_68);
        }
      }
    }
  }
  *param_1 = fVar20;
  return (char)param_1;
}

