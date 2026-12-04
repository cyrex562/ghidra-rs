
void FUN_140009cc0(ulonglong *param_1,byte param_2,undefined8 param_3,undefined8 param_4)

{
  byte bVar1;
  undefined8 *puVar2;
  ulonglong uVar3;
  undefined8 *puVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  undefined8 *puVar7;
  ulonglong uVar8;
  
  bVar1 = (byte)*param_1;
  if ((bVar1 & 1) == 0) {
    if (bVar1 != 0x2c) {
      uVar8 = (ulonglong)(bVar1 >> 1);
      *(byte *)param_1 = bVar1 + 2;
      puVar4 = (undefined8 *)((longlong)param_1 + 1);
      goto LAB_140009dcd;
    }
    uVar5 = 0x17;
    uVar3 = 0x16;
LAB_140009d18:
    uVar8 = uVar3;
    uVar3 = 0x16;
    if ((bVar1 & 1) != 0) {
      uVar3 = (*param_1 & 0xfffffffffffffffe) - 1;
    }
    uVar6 = uVar3 * 2;
    if (uVar3 * 2 < uVar5) {
      uVar6 = uVar5;
    }
    uVar6 = (uVar6 & 0xfffffffffffffff8) + 8;
    uVar5 = 0xfffffffffffffff8;
    if (uVar3 < 0x7ffffffffffffff4) {
      uVar5 = uVar6;
    }
    uVar3 = 0x1a;
    if (uVar5 != 0x18) {
      uVar3 = uVar5;
    }
    puVar4 = (undefined8 *)FUN_140007640(uVar3,uVar6,param_3,param_4);
    uVar5 = *param_1;
    puVar2 = (undefined8 *)param_1[2];
    puVar7 = (undefined8 *)((longlong)param_1 + 1);
    if ((uVar5 & 1) != 0) {
      puVar7 = puVar2;
    }
    FUN_140012980(puVar4,puVar7,uVar8);
    if ((uVar5 & 1) != 0) {
      FUN_140007720(puVar2);
    }
    *param_1 = uVar3 | 1;
    param_1[2] = (ulonglong)puVar4;
  }
  else {
    uVar8 = param_1[1];
    uVar5 = *param_1 & 0xfffffffffffffffe;
    if (uVar8 == uVar5 - 1) {
      uVar3 = uVar5 - 1;
      if (0xfffffffffffffff6 < uVar5) {
                    /* WARNING: Subroutine does not return */
        FUN_14000a7c0(uVar5,uVar8,param_3,param_4);
      }
      goto LAB_140009d18;
    }
    puVar4 = (undefined8 *)param_1[2];
  }
  param_1[1] = uVar8 + 1;
LAB_140009dcd:
  *(byte *)((longlong)puVar4 + uVar8) = param_2;
  *(undefined1 *)((longlong)puVar4 + uVar8 + 1) = 0;
  return;
}

