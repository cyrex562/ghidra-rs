
void FUN_004148e6(uint *param_1,undefined4 param_2,uint param_3,uint param_4,ushort param_5,
                 undefined4 param_6,uint param_7,uint param_8,ushort param_9)

{
  uint uVar1;
  ushort uVar2;
  uint uVar3;
  uint *puVar4;
  bool bVar5;
  uint local_48;
  uint uStack_44;
  uint local_40;
  uint local_38;
  uint uStack_34;
  uint local_30;
  
  local_40 = CONCAT22(local_40._2_2_,param_5);
  local_48 = param_3;
  uStack_44 = param_4;
  local_38 = param_7;
  uStack_34 = param_8;
  local_30 = CONCAT22(local_30._2_2_,param_9);
  if (((~local_40 & 0x7fff) == 0) && (puVar4 = &local_38, param_4 != 0x80000000 || param_3 != 0))
  goto LAB_004149e8;
  if (((~local_30 & 0x7fff) == 0) &&
     (puVar4 = &local_48, (param_8 ^ 0x80000000) != 0 || param_7 != 0)) goto LAB_004149e8;
  uVar1 = (uint)param_5;
  uVar3 = (uint)param_9;
  if ((short)(param_9 ^ param_5) < 0) {
    puVar4 = &local_48;
    if (-1 < (short)param_5) {
      puVar4 = &local_38;
    }
    goto LAB_004149e8;
  }
  if ((((~uVar1 & 0x7fff) != 0 || param_3 == 0 && param_4 == 0x80000000) &&
      ((~uVar3 & 0x7fff) != 0 || (param_8 ^ 0x80000000) == 0 && param_7 == 0)) &&
     ((param_4 != 0 || param_8 != 0) ||
      ((((param_9 | param_5) & 0x7fff) != 0 || param_3 != 0) || param_7 != 0))) {
    bVar5 = param_3 == param_7 && param_4 == param_8;
    if (param_3 == param_7 && param_4 == param_8) {
      bVar5 = uVar1 == uVar3;
    }
    if (!bVar5) {
      uVar2 = param_5 & 0x8000;
      if (uVar2 == (param_9 & 0x8000)) {
        if ((param_5 & 0x8000) != 0) {
          uVar2 = 1;
        }
        if (uVar2 != (uVar1 <= uVar3 &&
                     (uint)(param_8 < param_4 || param_4 - param_8 < (uint)(param_7 <= param_3)) <=
                     uVar1 - uVar3)) {
LAB_00414a04:
          puVar4 = &local_48;
          goto LAB_004149e8;
        }
      }
      else if ((short)param_5 < (short)param_9) goto LAB_00414a04;
    }
  }
  puVar4 = &local_38;
LAB_004149e8:
  uVar3 = puVar4[1];
  uVar1 = puVar4[2];
  *param_1 = *puVar4;
  param_1[1] = uVar3;
  *(short *)(param_1 + 2) = (short)uVar1;
  return;
}

