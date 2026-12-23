
float10 * __cdecl __floateixf(float10 *__return_storage_ptr__,uchar *param_1,uint param_2)

{
  uint uVar1;
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  byte bVar6;
  float10 *pfVar4;
  uint uVar5;
  byte bVar7;
  ushort uVar8;
  uint uVar9;
  uint uVar10;
  int iVar11;
  uint uVar12;
  uint uVar13;
  unkbyte10 extraout_ST0;
  undefined4 uVar14;
  short sVar15;
  short sVar16;
  undefined6 in_stack_ffffffa0;
  undefined2 in_stack_ffffffa6;
  undefined3 in_stack_ffffffac;
  uint local_2c [7];
  
  if (param_1 == (uchar *)0x0) {
    uVar9 = 1;
  }
  else {
    uVar8 = (short)(((uint)(param_1 + 7) & 0x1fff8) >> 3) - 1;
    sVar16 = 0xf;
    if (uVar8 != 0) {
      for (; uVar8 >> sVar16 == 0; sVar16 = sVar16 + -1) {
      }
    }
    bVar7 = 0x1f;
    if (uVar8 != 0) {
      bVar7 = (byte)sVar16;
    }
    uVar10 = 1 << (0x10 - (bVar7 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar9 = 8;
    if (uVar10 < 8) {
      uVar9 = uVar10;
    }
  }
  uVar9 = -uVar9 & ((ushort)(((short)(((uint)param_1 & 0xffff) >> 3) + 1) -
                            (ushort)(((uint)param_1 & 7) == 0)) - 1) + uVar9;
  pfVar4 = (float10 *)(uVar9 & 0xffff);
  uVar10 = (uint)pfVar4 >> 2;
  switch(uVar10) {
  case 0:
    break;
  case 1:
    pfVar4 = *(float10 **)__return_storage_ptr__;
    break;
  case 2:
    break;
  case 3:
    uVar14 = *(undefined4 *)((int)__return_storage_ptr__ + 8);
    sVar15 = (short)((int)uVar14 >> 0x1f);
    sVar16 = sVar15;
    goto LAB_0042d233;
  case 4:
    sVar15 = (short)*(undefined4 *)((int)__return_storage_ptr__ + 0xc);
    uVar14 = *(undefined4 *)((int)__return_storage_ptr__ + 8);
    sVar16 = (short)((uint)*(undefined4 *)((int)__return_storage_ptr__ + 0xc) >> 0x10);
LAB_0042d233:
    auVar2._4_2_ = sVar15;
    auVar2._0_4_ = uVar14;
    auVar2._6_2_ = sVar16;
    auVar2._8_6_ = in_stack_ffffffa0;
    auVar2._14_2_ = in_stack_ffffffa6;
    pfVar4 = __floattixf(*(float10 **)__return_storage_ptr__,(ulong128)auVar2);
    break;
  default:
    iVar11 = 0;
    if (pfVar4 != (float10 *)0x0) {
      iVar11 = 0;
      uVar5 = *(int *)((int)__return_storage_ptr__ + uVar10 * 4 + -4) >> 0x1f;
      do {
        uVar10 = uVar10 - 1;
        uVar1 = *(uint *)((int)__return_storage_ptr__ + uVar10 * 4);
        uVar12 = uVar1 ^ uVar5;
        uVar13 = 0x1f;
        if (uVar12 != 0) {
          for (; uVar12 >> uVar13 == 0; uVar13 = uVar13 - 1) {
          }
        }
        if (uVar12 == 0) {
          uVar13 = 0x3f;
        }
        iVar11 = (uVar13 ^ 0x1f) + iVar11;
      } while ((uVar1 == uVar5) && (uVar10 != 0));
    }
    uVar5 = ((int)pfVar4 * 8 + 1) - iVar11;
    uVar10 = uVar5 - 0x43;
    if (uVar5 < 0x43) {
      uVar10 = 0;
    }
    uVar5 = uVar10 >> 5;
    bVar7 = (byte)uVar10;
    if (uVar5 != 0) {
      iVar11 = uVar5 * 4;
      pfVar4 = __return_storage_ptr__;
      do {
        if (*(int *)pfVar4 != 0) {
          uVar5 = CONCAT13(1,in_stack_ffffffac);
          goto LAB_0042d2f5;
        }
        pfVar4 = (float10 *)((int)pfVar4 + 4);
        iVar11 = iVar11 + -4;
      } while (iVar11 != 0);
    }
    uVar5 = CONCAT13((*(uint *)((int)__return_storage_ptr__ + uVar5 * 4) & ~(-1 << (bVar7 & 0x1f)))
                     != 0,in_stack_ffffffac);
LAB_0042d2f5:
    if ((short)uVar9 == 0) {
      __return_storage_ptr__ = (float10 *)0x1;
    }
    uVar10 = uVar10 >> 3;
    uVar8 = *(ushort *)((int)__return_storage_ptr__ + uVar10 + 7);
    bVar6 = bVar7 & 7;
    uVar9 = (uint)(ushort)((uVar8 >> 8) >> bVar6);
    if (5 < bVar6) {
      local_2c[2] = 0;
      local_2c[1] = 0;
      local_2c[0] = 0;
      bVar7 = 0x43 - (bVar7 + 3 & 7);
      iVar11 = (int)(char)-(bVar7 >> 3 & 0xc);
      bVar7 = bVar7 & 0x1f;
      uVar9 = *(int *)((int)local_2c + iVar11 + 4) << bVar7 |
              *(uint *)((int)local_2c + iVar11) >> 0x20 - bVar7 | uVar9;
    }
    sVar16 = (short)((int)(uVar9 << 0x1d) >> 0x1f);
    auVar3._4_2_ = sVar16;
    auVar3._0_4_ = (int)(uVar9 << 0x1d) >> 0x1d;
    auVar3._6_2_ = sVar16;
    auVar3._8_6_ = in_stack_ffffffa0;
    auVar3._14_2_ = in_stack_ffffffa6;
    __floattixf((float10 *)
                (*(uint *)((int)__return_storage_ptr__ + uVar10) >> bVar6 |
                 ((uint)CONCAT12(*(undefined1 *)((int)__return_storage_ptr__ + uVar10 + 6),
                                 *(undefined2 *)((int)__return_storage_ptr__ + uVar10 + 4)) |
                 (uint)uVar8 << 0x18) << 0x20 - bVar6 | uVar5 >> 0x18),(ulong128)auVar3);
    pfVar4 = ldexp__func_37((float10 *)extraout_ST0,
                            (float10)CONCAT64(in_stack_ffffffa0,
                                              CONCAT22(sVar16,(short)((unkuint10)extraout_ST0 >>
                                                                     0x40))),uVar5);
  }
  return pfVar4;
}

