
float10 * FUN_1400222f0(float10 *param_1,ulonglong *param_2,ulonglong param_3)

{
  uint uVar1;
  short sVar2;
  uint uVar3;
  longlong lVar4;
  ushort uVar5;
  uint uVar6;
  byte bVar7;
  byte bVar8;
  byte bVar9;
  longlong lVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  uint uVar13;
  int iVar14;
  uint uVar15;
  ulonglong uVar16;
  uint uVar17;
  ulonglong uVar18;
  int iVar19;
  ulonglong uVar20;
  bool bVar21;
  float10 fVar22;
  ulonglong local_e8;
  ulonglong uStack_e0;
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
    uVar6 = 1;
  }
  else {
    uVar5 = (short)(((int)param_3 + 7U & 0x1fff8) >> 3) - 1;
    sVar2 = 0xf;
    if (uVar5 != 0) {
      for (; uVar5 >> sVar2 == 0; sVar2 = sVar2 + -1) {
      }
    }
    uVar17 = 1 << (0x10 - ((byte)sVar2 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar6 = 0x10;
    if (uVar17 < 0x10) {
      uVar6 = uVar17;
    }
  }
  uVar6 = -uVar6 & ((ushort)(((short)((param_3 & 0xffff) >> 3) + 1) - (ushort)((param_3 & 7) == 0))
                   + uVar6) - 1;
  uVar17 = uVar6 & 0xffff;
  uVar18 = (ulonglong)(uVar17 >> 2);
  fVar22 = (float10)0;
  switch(uVar18) {
  case 0:
    break;
  case 1:
    fVar22 = (float10)(int)*param_2;
    break;
  case 2:
    fVar22 = (float10)(longlong)*param_2;
    break;
  case 3:
    local_a8 = *(longlong *)((longlong)param_2 + 4) << 0x20 | (ulonglong)(uint)*param_2;
    local_a0 = *(longlong *)((longlong)param_2 + 4) >> 0x20;
    FUN_140022690((ulonglong *)&local_c8,&local_a8);
    fVar22 = local_c8;
    break;
  case 4:
    local_e8 = *param_2;
    uStack_e0 = param_2[1];
    FUN_140022690((ulonglong *)&local_d8,&local_e8);
    fVar22 = local_d8;
    break;
  default:
    if ((ulonglong)uVar17 == 0) {
      lVar10 = 0;
    }
    else {
      uVar15 = *(int *)((longlong)param_2 + uVar18 * 4 + -4) >> 0x1f;
      lVar10 = 0;
      do {
        uVar18 = uVar18 - 1;
        uVar1 = *(uint *)((longlong)param_2 + uVar18 * 4);
        uVar13 = uVar1 ^ uVar15;
        uVar3 = 0x1f;
        if (uVar13 != 0) {
          for (; uVar13 >> uVar3 == 0; uVar3 = uVar3 - 1) {
          }
        }
        lVar10 = (ulonglong)(uVar3 ^ 0x1f) + lVar10;
      } while ((uVar1 == uVar15) && (uVar18 != 0));
    }
    uVar16 = ((ulonglong)uVar17 * 8 + 1) - lVar10;
    uVar18 = 0;
    if (0x42 < uVar16) {
      uVar18 = uVar16 - 0x43;
    }
    uVar16 = uVar18 >> 5;
    iVar14 = (int)uVar18;
    bVar9 = (byte)uVar18;
    if (uVar16 != 0) {
      lVar10 = 0;
      do {
        if (*(int *)((longlong)param_2 + lVar10) != 0) {
          bVar21 = true;
          goto LAB_1400224ab;
        }
        lVar10 = lVar10 + 4;
      } while (uVar16 * 4 != lVar10);
    }
    bVar21 = (*(uint *)((longlong)param_2 + uVar16 * 4) & ~(-1 << (bVar9 & 0x1f))) != 0;
LAB_1400224ab:
    if ((short)uVar6 == 0) {
      param_2 = (ulonglong *)0x1;
    }
    uVar20 = uVar18 >> 3;
    uVar5 = *(ushort *)((longlong)param_2 + uVar20 + 7);
    bVar8 = (byte)(uVar5 >> 8);
    bVar7 = bVar9 & 7;
    local_98 = ((ulonglong)
                CONCAT16(*(undefined1 *)((longlong)param_2 + uVar20 + 6),
                         CONCAT24(*(undefined2 *)((longlong)param_2 + uVar20 + 4),
                                  *(undefined4 *)((longlong)param_2 + uVar20))) |
               (ulonglong)uVar5 << 0x38) >> bVar7 | (ulonglong)bVar8 << 0x40 - bVar7;
    uVar16 = (ulonglong)(bVar8 >> bVar7);
    if (5 < bVar7) {
      bVar7 = *(byte *)((longlong)param_2 + uVar20 + 9);
      bVar8 = 0x43 - (bVar9 + 3 & 7);
      uVar11 = (ulonglong)bVar7 << (bVar8 & 0x3f);
      uVar12 = uVar11;
      uVar20 = 0L << (bVar8 & 0x3f) | (ulonglong)(bVar7 >> 0x40 - (bVar8 & 0x3f));
      if ((bVar8 & 0x40) != 0) {
        uVar12 = 0;
        uVar20 = uVar11;
      }
      uVar16 = uVar16 | uVar20;
      local_98 = local_98 | uVar12;
    }
    local_98 = bVar21 | local_98;
    local_90 = (longlong)(uVar16 << 0x3d) >> 0x3d;
    FUN_140022690((ulonglong *)&local_b8,&local_98);
    uStack_60 = (ushort)((unkuint10)local_b8 >> 0x40);
    local_68 = SUB108(local_b8,0);
    uVar16 = (ulonglong)(uStack_60 & 0x7fff);
    fVar22 = local_b8;
    if (uVar16 < 0x8000 && (ulonglong)(0x7fffffffffffffff < local_68) <= 0x7fff - uVar16) {
      uVar6 = uStack_60 & 0x7fff;
      if ((uStack_60 & 0x7fff) == 0) {
        lVar10 = 0x3f;
        if (local_68 * 2 != 0) {
          for (; local_68 * 2 >> lVar10 == 0; lVar10 = lVar10 + -1) {
          }
        }
        uVar16 = (ulonglong)uStack_60 * 2 - ((longlong)local_68 >> 0x3f) & 0xffff;
        lVar4 = 0x3f;
        if (uVar16 != 0) {
          for (; uVar16 >> lVar4 == 0; lVar4 = lVar4 + -1) {
          }
        }
        uVar6 = (uint)lVar4 ^ 0x3f;
        if (uVar16 == 0) {
          uVar6 = ((uint)lVar10 ^ 0x3f) + 0x40;
        }
        uVar6 = 0x40 - uVar6;
      }
      if ((int)(0x7ffe - uVar6) < iVar14) {
        bStack_7f = (byte)((unkuint10)local_b8 >> 0x48);
        fVar22 = (float10)INFINITY;
        if ((bStack_7f & 0x80) != 0) {
          fVar22 = (float10)-INFINITY;
        }
      }
      else {
        iVar19 = uVar6 + iVar14;
        if (iVar19 == 0 || SCARRY4(uVar6,iVar14) != iVar19 < 0) {
          uVar16 = (ulonglong)uStack_60 << (bVar9 & 0x3f) | local_68 >> 0x40 - (bVar9 & 0x3f);
          local_68 = local_68 << (bVar9 & 0x3f);
          if ((uVar18 & 0x40) == 0) {
            uVar18 = local_68;
          }
          else {
            uVar18 = 0;
            uVar16 = local_68;
          }
          fVar22 = (float10)CONCAT28(uStack_60 & 0x8000 | (ushort)uVar16,uVar18);
        }
        else if ((int)uVar6 < 1) {
          bVar9 = 1 - (char)uVar6;
          lVar10 = 0;
          if ((bVar9 & 0x40) == 0) {
            lVar10 = local_68 << (bVar9 & 0x3f);
          }
          fVar22 = (float10)CONCAT28((ushort)iVar19 | uStack_60 & 0x8000,lVar10);
        }
        else {
          fVar22 = (float10)CONCAT28(uStack_60 + (short)uVar18,local_68);
        }
      }
    }
  }
  *param_1 = fVar22;
  return param_1;
}

