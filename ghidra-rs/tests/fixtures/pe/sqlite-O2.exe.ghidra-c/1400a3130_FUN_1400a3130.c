
void FUN_1400a3130(ulonglong *param_1,byte *param_2)

{
  undefined1 auVar1 [16];
  byte *pbVar2;
  undefined8 *puVar3;
  undefined8 *puVar4;
  byte *pbVar5;
  undefined1 auVar6 [16];
  
  pbVar2 = *(byte **)(param_2 + 0x10);
  if ((*pbVar2 != 0xb0) && (pbVar5 = *(byte **)(param_2 + 0x18), *pbVar5 != 0xb0)) {
    if ((pbVar2[5] & 1) == 0) {
      if (((pbVar5[5] & 1) != 0) ||
         (puVar3 = FUN_140055ee0(param_1,pbVar2), puVar3 == (undefined8 *)0x0)) goto LAB_1400a3184;
    }
    else {
      pbVar5 = pbVar2;
LAB_1400a3184:
      puVar3 = FUN_140055ee0(param_1,pbVar5);
    }
    pbVar2 = *(byte **)(param_2 + 0x18);
    if ((pbVar2[5] & 1) == 0) {
      pbVar5 = *(byte **)(param_2 + 0x10);
      if (((pbVar5 != (byte *)0x0) && ((pbVar5[5] & 1) != 0)) ||
         (puVar4 = FUN_140055ee0(param_1,pbVar2), puVar4 == (undefined8 *)0x0)) goto LAB_1400a31f1;
    }
    else {
      pbVar5 = pbVar2;
LAB_1400a31f1:
      puVar4 = FUN_140055ee0(param_1,pbVar5);
    }
    if (puVar3 == puVar4) goto LAB_1400a31c5;
  }
  param_2[5] = param_2[5] ^ 2;
LAB_1400a31c5:
  auVar1 = *(undefined1 (*) [16])(param_2 + 0x10);
  auVar6._8_4_ = auVar1._0_4_;
  auVar6._0_8_ = auVar1._8_8_;
  auVar6._12_4_ = auVar1._4_4_;
  *(undefined1 (*) [16])(param_2 + 0x10) = auVar6;
  if (0x35 < *param_2) {
    *param_2 = (*param_2 - 0x36 ^ 2) + 0x36;
  }
  return;
}

