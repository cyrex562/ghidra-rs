
float10 * FUN_140020af0(float10 *param_1,ulonglong *param_2,ulonglong param_3)

{
  short sVar1;
  ulonglong uVar2;
  byte bVar3;
  ushort uVar4;
  uint uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  byte bVar9;
  byte bVar10;
  byte bVar12;
  ulonglong uVar11;
  uint uVar13;
  longlong lVar14;
  uint uVar15;
  int iVar16;
  longlong lVar17;
  bool bVar18;
  float10 fVar19;
  ulonglong local_d8;
  ulonglong uStack_d0;
  float10 local_c8;
  float10 local_b8;
  float10 local_a8;
  ulonglong local_98;
  ulonglong local_90;
  ulonglong local_88;
  ulonglong local_80;
  ulonglong local_68;
  ushort uStack_60;
  
  if (param_3 == 0) {
    uVar5 = 1;
  }
  else {
    uVar4 = (short)(((int)param_3 + 7U & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar4 != 0) {
      for (; uVar4 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    uVar15 = 1 << (0x10 - ((byte)sVar1 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar5 = 0x10;
    if (uVar15 < 0x10) {
      uVar5 = uVar15;
    }
  }
  uVar5 = -uVar5 & ((ushort)(((short)((param_3 & 0xffff) >> 3) + 1) - (ushort)((param_3 & 7) == 0))
                   + uVar5) - 1;
  uVar15 = uVar5 & 0xffff;
  uVar6 = (ulonglong)uVar15;
  uVar11 = (ulonglong)(uVar15 >> 2);
  fVar19 = (float10)0;
  switch(uVar11) {
  case 0:
    break;
  case 1:
    fVar19 = (float10)(uint)*param_2;
    break;
  case 2:
    fVar19 = (float10)(longlong)*param_2 +
             (float10)*(float *)(&DAT_14002cc68 + (ulonglong)((longlong)*param_2 < 0) * 4);
    break;
  case 3:
    local_90 = *(ulonglong *)((longlong)param_2 + 4) >> 0x20;
    local_98 = *(ulonglong *)((longlong)param_2 + 4) << 0x20 | (ulonglong)(uint)*param_2;
    FUN_140020e30((ulonglong *)&local_b8,&local_98);
    fVar19 = local_b8;
    break;
  case 4:
    local_d8 = *param_2;
    uStack_d0 = param_2[1];
    FUN_140020e30((ulonglong *)&local_c8,&local_d8);
    fVar19 = local_c8;
    break;
  default:
    if (uVar6 == 0) {
      lVar14 = 0;
    }
    else {
      lVar17 = -1;
      lVar14 = 0;
      do {
        uVar15 = *(uint *)((longlong)param_2 + lVar17 * 4 + uVar6);
        uVar13 = 0x1f;
        if (uVar15 != 0) {
          for (; uVar15 >> uVar13 == 0; uVar13 = uVar13 - 1) {
          }
        }
        lVar14 = (ulonglong)(uVar13 ^ 0x1f) + lVar14;
      } while ((uVar15 == 0) && (uVar2 = -lVar17, lVar17 = lVar17 + -1, uVar2 != uVar11));
    }
    uVar11 = uVar6 * 8 - lVar14;
    uVar6 = 0;
    if (0x41 < uVar11) {
      uVar6 = uVar11 - 0x42;
    }
    uVar15 = (uint)uVar6;
    uVar13 = uVar15 >> 5;
    bVar10 = (byte)uVar6;
    if (uVar13 != 0) {
      uVar11 = 0;
      do {
        if (*(int *)((longlong)param_2 + uVar11) != 0) {
          bVar18 = true;
          goto LAB_140020cbb;
        }
        uVar11 = uVar11 + 4;
      } while (uVar13 * 4 != uVar11);
    }
    bVar18 = (*(uint *)((longlong)param_2 + (ulonglong)uVar13 * 4) & ~(-1 << (bVar10 & 0x1f))) != 0;
LAB_140020cbb:
    if ((short)uVar5 == 0) {
      param_2 = (ulonglong *)0x1;
    }
    uVar11 = uVar6 >> 3;
    uVar4 = *(ushort *)((longlong)param_2 + uVar11 + 7);
    bVar12 = (byte)(uVar4 >> 8);
    bVar9 = bVar10 & 7;
    bVar3 = bVar12 >> bVar9;
    uVar5 = (uint)bVar3;
    if ((~uVar15 & 7) == 0) {
      uVar5 = (uint)bVar3 | (uint)*(byte *)((longlong)param_2 + uVar11 + 9) * 2;
    }
    local_88 = ((ulonglong)
                CONCAT16(*(undefined1 *)((longlong)param_2 + uVar11 + 6),
                         CONCAT24(*(undefined2 *)((longlong)param_2 + uVar11 + 4),
                                  *(undefined4 *)((longlong)param_2 + uVar11))) |
               (ulonglong)uVar4 << 0x38) >> bVar9 | (ulonglong)bVar12 << 0x40 - bVar9 |
               (ulonglong)bVar18;
    local_80 = (ulonglong)(uVar5 & 3);
    FUN_140020e30((ulonglong *)&local_a8,&local_88);
    uStack_60 = (ushort)((unkuint10)local_a8 >> 0x40);
    uVar11 = (ulonglong)uStack_60;
    local_68 = SUB108(local_a8,0);
    fVar19 = local_a8;
    if (uVar11 < 0x8000 && (ulonglong)(0x7fffffffffffffff < local_68) <= 0x7fff - uVar11) {
      uVar5 = (uint)uStack_60;
      if (uVar11 == 0) {
        uVar13 = (uint)uStack_60 * 2 - ((int)((unkuint10)local_a8 >> 0x20) >> 0x1f) & 0xffff;
        lVar14 = 0x3f;
        if (uVar13 != 0) {
          for (; uVar13 >> lVar14 == 0; lVar14 = lVar14 + -1) {
          }
        }
        lVar17 = 0x3f;
        if (local_68 * 2 != 0) {
          for (; local_68 * 2 >> lVar17 == 0; lVar17 = lVar17 + -1) {
          }
        }
        uVar5 = ((uint)lVar17 ^ 0x3f) + 0x40;
        if (uVar13 != 0) {
          uVar5 = (uint)lVar14 ^ 0x3f;
        }
        uVar5 = 0x40 - uVar5;
      }
      fVar19 = (float10)INFINITY;
      if ((int)uVar15 <= (int)(0x7ffe - uVar5)) {
        iVar16 = uVar5 + uVar15;
        if (iVar16 == 0 || SCARRY4(uVar5,uVar15) != iVar16 < 0) {
          uVar7 = local_68 << (bVar10 & 0x3f);
          uVar8 = uVar7;
          uVar2 = 0;
          if ((uVar6 & 0x40) == 0) {
            uVar8 = uVar11 << (bVar10 & 0x3f) | local_68 >> 0x40 - (bVar10 & 0x3f);
            uVar2 = uVar7;
          }
          fVar19 = (float10)CONCAT28((short)uVar8,uVar2);
        }
        else if ((int)uVar5 < 1) {
          bVar10 = 1 - (char)uVar5;
          lVar14 = 0;
          if ((bVar10 & 0x40) == 0) {
            lVar14 = local_68 << (bVar10 & 0x3f);
          }
          fVar19 = (float10)CONCAT28((short)iVar16,lVar14);
        }
        else {
          fVar19 = (float10)CONCAT28(uStack_60 + (short)uVar6,local_68);
        }
      }
    }
  }
  *param_1 = fVar19;
  return param_1;
}

