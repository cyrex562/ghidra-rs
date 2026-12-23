
/* WARNING: Variable defined which should be unmapped: __return_storage_ptr__ */

float16 * __cdecl __floateitf(float16 *__return_storage_ptr__,uchar *param_1,uint param_2)

{
  int iVar1;
  short sVar2;
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  byte bVar7;
  uint uVar8;
  ushort uVar9;
  undefined4 uVar10;
  undefined4 uVar11;
  undefined4 uVar12;
  uint uVar13;
  uint uVar14;
  undefined4 uVar15;
  int iVar16;
  uint uVar17;
  uint uVar18;
  int *piVar19;
  undefined4 in_stack_ffffff48;
  undefined4 in_stack_ffffff4c;
  undefined4 in_stack_ffffff60;
  undefined3 in_stack_ffffff64;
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
    uVar8 = 1;
  }
  else {
    uVar9 = (short)((param_2 + 7 & 0x1fff8) >> 3) - 1;
    sVar2 = 0xf;
    if (uVar9 != 0) {
      for (; uVar9 >> sVar2 == 0; sVar2 = sVar2 + -1) {
      }
    }
    bVar7 = 0x1f;
    if (uVar9 != 0) {
      bVar7 = (byte)sVar2;
    }
    uVar13 = 1 << (0x10 - (bVar7 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar8 = 8;
    if (uVar13 < 8) {
      uVar8 = uVar13;
    }
  }
  uVar13 = -uVar8 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0))
                    - 1) + uVar8;
  uVar8 = uVar13 & 0xffff;
  uVar14 = uVar8 >> 2;
  uVar10 = 0;
  uVar11 = 0;
  uVar12 = 0;
  uVar15 = 0;
  switch(uVar14) {
  case 0:
    break;
  case 1:
    __floatsitf((float16 *)&local_70,*(int *)param_1);
    uVar10 = local_68;
    uVar11 = local_64;
    uVar12 = local_6c;
    uVar15 = local_70;
    break;
  case 2:
    __floatditf((float16 *)&local_60,CONCAT44(in_stack_ffffff60,*(undefined4 *)(param_1 + 4)));
    uVar10 = local_58;
    uVar11 = local_54;
    uVar12 = local_5c;
    uVar15 = local_60;
    break;
  case 3:
    auVar4._4_4_ = in_stack_ffffff4c;
    auVar4._0_4_ = in_stack_ffffff48;
    auVar4._8_4_ = *(undefined4 *)param_1;
    auVar4._12_4_ = *(undefined4 *)(param_1 + 4);
    __floattitf_x86((float16 *)&local_50,(float16)auVar4);
    uVar10 = local_48;
    uVar11 = local_44;
    uVar12 = local_4c;
    uVar15 = local_50;
    break;
  case 4:
    auVar3._4_4_ = in_stack_ffffff4c;
    auVar3._0_4_ = in_stack_ffffff48;
    auVar3._8_4_ = *(undefined4 *)param_1;
    auVar3._12_4_ = *(undefined4 *)(param_1 + 4);
    __floattitf_x86((float16 *)&local_40,(float16)auVar3);
    uVar10 = local_38;
    uVar11 = local_34;
    uVar12 = local_3c;
    uVar15 = local_40;
    break;
  default:
    iVar16 = 0;
    if (uVar8 != 0) {
      iVar16 = 0;
      iVar1 = uVar14 * 4;
      do {
        uVar14 = uVar14 - 1;
        uVar17 = *(uint *)(param_1 + uVar14 * 4) ^ *(int *)(param_1 + iVar1 + -4) >> 0x1f;
        uVar18 = 0x1f;
        if (uVar17 != 0) {
          for (; uVar17 >> uVar18 == 0; uVar18 = uVar18 - 1) {
          }
        }
        if (uVar17 == 0) {
          uVar18 = 0x3f;
        }
        iVar16 = (uVar18 ^ 0x1f) + iVar16;
      } while ((*(uint *)(param_1 + uVar14 * 4) == *(int *)(param_1 + iVar1 + -4) >> 0x1f) &&
              (uVar14 != 0));
    }
    uVar8 = (uVar8 * 8 + 1) - iVar16;
    uVar14 = uVar8 - 0x74;
    if (uVar8 < 0x74) {
      uVar14 = 0;
    }
    uVar8 = uVar14 >> 5;
    if (uVar8 != 0) {
      iVar16 = uVar8 * 4;
      piVar19 = (int *)param_1;
      do {
        if (*piVar19 != 0) {
          uVar8 = CONCAT13(1,in_stack_ffffff64);
          goto LAB_0042cc9b;
        }
        piVar19 = piVar19 + 1;
        iVar16 = iVar16 + -4;
      } while (iVar16 != 0);
    }
    uVar8 = CONCAT13((*(uint *)(param_1 + uVar8 * 4) & ~(-1 << ((byte)uVar14 & 0x1f))) != 0,
                     in_stack_ffffff64);
LAB_0042cc9b:
    if ((short)uVar13 == 0) {
      param_1 = (uchar *)0x1;
    }
    uVar13 = uVar14 >> 3;
    uVar17 = *(uint *)(param_1 + uVar13 + 6) << 0x10 | *(uint *)(param_1 + uVar13 + 2) >> 0x10;
    bVar7 = (byte)uVar14 & 7;
    uVar18 = ((uint)*(ushort *)(param_1 + uVar13 + 10) << 0x10 |
             *(uint *)(param_1 + uVar13 + 6) >> 0x10) * 2 << (~bVar7 & 0x1f);
    auVar5._4_4_ = in_stack_ffffff4c;
    auVar5._0_4_ = in_stack_ffffff48;
    auVar5._8_4_ = (*(uint *)(param_1 + uVar13 + 2) << 0x10 | (uint)*(ushort *)(param_1 + uVar13))
                   >> bVar7 | uVar17 << 0x20 - bVar7 | uVar8 >> 0x18;
    auVar5._12_4_ = uVar17 >> bVar7 | uVar18;
    __floattitf_x86((float16 *)local_80,(float16)auVar5);
    auVar6._4_4_ = uVar14;
    auVar6._0_4_ = local_74;
    auVar6._8_4_ = in_stack_ffffff60;
    auVar6._12_4_ = uVar8;
    ldexp__func_50((float16 *)local_80._4_4_,(float16)auVar6,uVar18);
    *(undefined4 *)__return_storage_ptr__ = local_30;
    *(undefined4 *)((int)__return_storage_ptr__ + 4) = uStack_2c;
    *(undefined4 *)((int)__return_storage_ptr__ + 8) = uStack_28;
    *(undefined4 *)((int)__return_storage_ptr__ + 0xc) = uStack_24;
    return __return_storage_ptr__;
  }
  *(undefined4 *)__return_storage_ptr__ = uVar15;
  *(undefined4 *)((int)__return_storage_ptr__ + 4) = uVar12;
  *(undefined4 *)((int)__return_storage_ptr__ + 8) = uVar10;
  *(undefined4 *)((int)__return_storage_ptr__ + 0xc) = uVar11;
  return __return_storage_ptr__;
}

