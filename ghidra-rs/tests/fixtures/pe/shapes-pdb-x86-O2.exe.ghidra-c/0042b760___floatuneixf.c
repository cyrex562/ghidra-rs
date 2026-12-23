
float10 * __cdecl __floatuneixf(float10 *__return_storage_ptr__,uchar *param_1,uint param_2)

{
  short sVar1;
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  byte bVar4;
  float10 *pfVar5;
  ushort uVar6;
  uint uVar7;
  uint uVar8;
  uint *puVar9;
  uint uVar10;
  int iVar11;
  uint uVar12;
  unkbyte10 extraout_ST0;
  undefined2 uVar13;
  undefined2 uVar14;
  undefined6 in_stack_ffffffc0;
  undefined2 in_stack_ffffffc6;
  bool local_35;
  
  if (param_1 == (uchar *)0x0) {
    uVar7 = 1;
  }
  else {
    uVar6 = (short)(((uint)(param_1 + 7) & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar6 != 0) {
      for (; uVar6 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    bVar4 = 0x1f;
    if (uVar6 != 0) {
      bVar4 = (byte)sVar1;
    }
    uVar10 = 1 << (0x10 - (bVar4 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar7 = 8;
    if (uVar10 < 8) {
      uVar7 = uVar10;
    }
  }
  uVar7 = -uVar7 & ((ushort)(((short)(((uint)param_1 & 0xffff) >> 3) + 1) -
                            (ushort)(((uint)param_1 & 7) == 0)) - 1) + uVar7;
  pfVar5 = (float10 *)(uVar7 & 0xffff);
  uVar10 = (uint)pfVar5 >> 2;
  switch(uVar10) {
  case 0:
    break;
  case 1:
    pfVar5 = *(float10 **)__return_storage_ptr__;
    break;
  case 2:
    pfVar5 = *(float10 **)__return_storage_ptr__;
    break;
  case 3:
    uVar13 = 0;
    uVar14 = 0;
    goto LAB_0042b829;
  case 4:
    uVar13 = (undefined2)*(undefined4 *)((int)__return_storage_ptr__ + 0xc);
    uVar14 = (undefined2)((uint)*(undefined4 *)((int)__return_storage_ptr__ + 0xc) >> 0x10);
LAB_0042b829:
    auVar2._4_2_ = uVar13;
    auVar2._0_4_ = *(undefined4 *)((int)__return_storage_ptr__ + 8);
    auVar2._6_2_ = uVar14;
    auVar2._8_6_ = in_stack_ffffffc0;
    auVar2._14_2_ = in_stack_ffffffc6;
    pfVar5 = __floatuntixf(*(float10 **)__return_storage_ptr__,(ulong128)auVar2);
    break;
  default:
    iVar11 = 0;
    if (pfVar5 != (float10 *)0x0) {
      iVar11 = 0;
      puVar9 = (uint *)(((int)pfVar5 - 4U) + (int)__return_storage_ptr__);
      do {
        uVar10 = uVar10 - 1;
        uVar8 = *puVar9;
        uVar12 = 0x1f;
        if (uVar8 != 0) {
          for (; uVar8 >> uVar12 == 0; uVar12 = uVar12 - 1) {
          }
        }
        if (uVar8 == 0) {
          uVar12 = 0x3f;
        }
        iVar11 = (uVar12 ^ 0x1f) + iVar11;
      } while ((uVar8 == 0) && (puVar9 = puVar9 + -1, uVar10 != 0));
    }
    uVar10 = (int)pfVar5 * 8 - iVar11;
    uVar8 = uVar10 - 0x42;
    if (uVar10 < 0x42) {
      uVar8 = 0;
    }
    uVar10 = uVar8 >> 5;
    if (uVar10 != 0) {
      iVar11 = uVar10 * 4;
      pfVar5 = __return_storage_ptr__;
      do {
        if (*(int *)pfVar5 != 0) {
          local_35 = true;
          goto LAB_0042b8d5;
        }
        pfVar5 = (float10 *)((int)pfVar5 + 4);
        iVar11 = iVar11 + -4;
      } while (iVar11 != 0);
    }
    local_35 = (*(uint *)((int)__return_storage_ptr__ + uVar10 * 4) & ~(-1 << ((byte)uVar8 & 0x1f)))
               != 0;
LAB_0042b8d5:
    if ((short)uVar7 == 0) {
      __return_storage_ptr__ = (float10 *)0x1;
    }
    uVar12 = uVar8 >> 3;
    uVar6 = *(ushort *)((int)__return_storage_ptr__ + uVar12 + 7);
    bVar4 = (byte)uVar8 & 7;
    uVar10 = *(uint *)((int)__return_storage_ptr__ + uVar12) >> bVar4 |
             ((uint)CONCAT12(*(undefined1 *)((int)__return_storage_ptr__ + uVar12 + 6),
                             *(undefined2 *)((int)__return_storage_ptr__ + uVar12 + 4)) |
             (uint)uVar6 << 0x18) << 0x20 - bVar4;
    uVar7 = (uint)(ushort)((uVar6 >> 8) >> bVar4);
    if ((~uVar8 & 7) == 0) {
      uVar7 = (uint)*(byte *)((int)__return_storage_ptr__ + uVar12 + 9) * 2 | uVar7;
    }
    uVar13 = 0;
    auVar3._4_4_ = 0;
    auVar3._0_4_ = uVar7 & 3;
    auVar3._8_6_ = in_stack_ffffffc0;
    auVar3._14_2_ = in_stack_ffffffc6;
    __floatuntixf((float10 *)(uVar10 | local_35),(ulong128)auVar3);
    pfVar5 = ldexp__func_37((float10 *)extraout_ST0,
                            (float10)CONCAT64(in_stack_ffffffc0,
                                              CONCAT22(uVar13,(short)((unkuint10)extraout_ST0 >>
                                                                     0x40))),uVar10);
  }
  return pfVar5;
}

