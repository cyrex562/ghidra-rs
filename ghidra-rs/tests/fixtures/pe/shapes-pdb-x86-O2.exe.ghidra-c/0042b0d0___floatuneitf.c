
/* WARNING: Variable defined which should be unmapped: __return_storage_ptr__ */

float16 * __cdecl __floatuneitf(float16 *__return_storage_ptr__,uchar *param_1,uint param_2)

{
  short sVar1;
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  byte bVar6;
  uint uVar7;
  ushort uVar8;
  undefined4 uVar9;
  undefined4 uVar10;
  uint uVar11;
  undefined4 uVar12;
  uint *puVar13;
  uint uVar14;
  uint uVar15;
  undefined4 uVar16;
  int iVar17;
  uint uVar18;
  int *piVar19;
  undefined4 in_stack_ffffff48;
  undefined4 in_stack_ffffff4c;
  undefined4 in_stack_ffffff60;
  undefined4 in_stack_ffffff64;
  undefined3 in_stack_ffffff68;
  undefined1 local_80 [12];
  undefined4 local_74;
  undefined4 local_70;
  undefined4 local_6c;
  undefined4 local_68;
  undefined4 local_64;
  undefined4 local_60;
  undefined4 local_5c;
  undefined4 local_58;
  undefined4 local_54;
  undefined4 local_50;
  undefined4 local_4c;
  undefined4 local_48;
  undefined4 local_44;
  undefined4 local_40;
  undefined4 local_3c;
  undefined4 local_38;
  undefined4 local_34;
  undefined4 local_30;
  undefined4 uStack_2c;
  undefined4 uStack_28;
  undefined4 uStack_24;
  
  if (param_2 == 0) {
    uVar7 = 1;
  }
  else {
    uVar8 = (short)((param_2 + 7 & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar8 != 0) {
      for (; uVar8 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    bVar6 = 0x1f;
    if (uVar8 != 0) {
      bVar6 = (byte)sVar1;
    }
    uVar14 = 1 << (0x10 - (bVar6 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar7 = 8;
    if (uVar14 < 8) {
      uVar7 = uVar14;
    }
  }
  uVar14 = -uVar7 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0))
                    - 1) + uVar7;
  uVar7 = uVar14 & 0xffff;
  uVar15 = uVar7 >> 2;
  uVar9 = 0;
  uVar10 = 0;
  uVar12 = 0;
  uVar16 = 0;
  switch(uVar15) {
  case 0:
    break;
  case 1:
    __floatunsitf((float16 *)&local_70,*(uint *)param_1);
    uVar9 = local_68;
    uVar10 = local_64;
    uVar12 = local_6c;
    uVar16 = local_70;
    break;
  case 2:
    __floatunditf((float16 *)&local_60,CONCAT44(in_stack_ffffff60,*(undefined4 *)(param_1 + 4)));
    uVar9 = local_58;
    uVar10 = local_54;
    uVar12 = local_5c;
    uVar16 = local_60;
    break;
  case 3:
    auVar3._4_4_ = in_stack_ffffff4c;
    auVar3._0_4_ = in_stack_ffffff48;
    auVar3._8_4_ = *(undefined4 *)param_1;
    auVar3._12_4_ = *(undefined4 *)(param_1 + 4);
    __floatuntitf_x86((float16 *)&local_50,(float16)auVar3);
    uVar9 = local_48;
    uVar10 = local_44;
    uVar12 = local_4c;
    uVar16 = local_50;
    break;
  case 4:
    auVar2._4_4_ = in_stack_ffffff4c;
    auVar2._0_4_ = in_stack_ffffff48;
    auVar2._8_4_ = *(undefined4 *)param_1;
    auVar2._12_4_ = *(undefined4 *)(param_1 + 4);
    __floatuntitf_x86((float16 *)&local_40,(float16)auVar2);
    uVar9 = local_38;
    uVar10 = local_34;
    uVar12 = local_3c;
    uVar16 = local_40;
    break;
  default:
    iVar17 = 0;
    if (uVar7 != 0) {
      iVar17 = 0;
      puVar13 = (uint *)(param_1 + (uVar7 - 4));
      do {
        uVar15 = uVar15 - 1;
        uVar11 = *puVar13;
        uVar18 = 0x1f;
        if (uVar11 != 0) {
          for (; uVar11 >> uVar18 == 0; uVar18 = uVar18 - 1) {
          }
        }
        if (uVar11 == 0) {
          uVar18 = 0x3f;
        }
        iVar17 = (uVar18 ^ 0x1f) + iVar17;
      } while ((uVar11 == 0) && (puVar13 = puVar13 + -1, uVar15 != 0));
    }
    uVar7 = uVar7 * 8 - iVar17;
    uVar15 = uVar7 - 0x73;
    if (uVar7 < 0x73) {
      uVar15 = 0;
    }
    uVar7 = uVar15 >> 5;
    if (uVar7 != 0) {
      iVar17 = uVar7 * 4;
      piVar19 = (int *)param_1;
      do {
        if (*piVar19 != 0) {
          uVar7 = CONCAT13(1,in_stack_ffffff68);
          goto LAB_0042b2eb;
        }
        piVar19 = piVar19 + 1;
        iVar17 = iVar17 + -4;
      } while (iVar17 != 0);
    }
    uVar7 = CONCAT13((*(uint *)(param_1 + uVar7 * 4) & ~(-1 << ((byte)uVar15 & 0x1f))) != 0,
                     in_stack_ffffff68);
LAB_0042b2eb:
    if ((short)uVar14 == 0) {
      param_1 = (uchar *)0x1;
    }
    uVar14 = uVar15 >> 3;
    uVar11 = *(uint *)(param_1 + uVar14 + 6) << 0x10 | *(uint *)(param_1 + uVar14 + 2) >> 0x10;
    bVar6 = (byte)uVar15 & 7;
    auVar4._4_4_ = in_stack_ffffff4c;
    auVar4._0_4_ = in_stack_ffffff48;
    auVar4._8_4_ = (*(uint *)(param_1 + uVar14 + 2) << 0x10 | (uint)*(ushort *)(param_1 + uVar14))
                   >> bVar6 | uVar11 << 0x20 - bVar6 | uVar7 >> 0x18;
    auVar4._12_4_ =
         uVar11 >> bVar6 |
         ((uint)*(ushort *)(param_1 + uVar14 + 10) << 0x10 | *(uint *)(param_1 + uVar14 + 6) >> 0x10
         ) * 2 << (~bVar6 & 0x1f);
    __floatuntitf_x86((float16 *)local_80,(float16)auVar4);
    auVar5._4_4_ = uVar15;
    auVar5._0_4_ = local_74;
    auVar5._8_4_ = in_stack_ffffff60;
    auVar5._12_4_ = in_stack_ffffff64;
    ldexp__func_50((float16 *)local_80._4_4_,(float16)auVar5,uVar7);
    *(undefined4 *)__return_storage_ptr__ = local_30;
    *(undefined4 *)((int)__return_storage_ptr__ + 4) = uStack_2c;
    *(undefined4 *)((int)__return_storage_ptr__ + 8) = uStack_28;
    *(undefined4 *)((int)__return_storage_ptr__ + 0xc) = uStack_24;
    return __return_storage_ptr__;
  }
  *(undefined4 *)__return_storage_ptr__ = uVar16;
  *(undefined4 *)((int)__return_storage_ptr__ + 4) = uVar12;
  *(undefined4 *)((int)__return_storage_ptr__ + 8) = uVar9;
  *(undefined4 *)((int)__return_storage_ptr__ + 0xc) = uVar10;
  return __return_storage_ptr__;
}

