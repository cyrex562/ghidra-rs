
void FUN_140015cd0(ulonglong *param_1,longlong param_2)

{
  byte *pbVar1;
  undefined8 *puVar2;
  byte *pbVar3;
  
  if ((*(byte *)(param_2 + 5) & 2) == 0) {
    pbVar3 = *(byte **)(param_2 + 0x10);
    if ((pbVar3[5] & 1) != 0) goto LAB_140015d2e;
    pbVar1 = pbVar3;
    pbVar3 = *(byte **)(param_2 + 0x18);
  }
  else {
    pbVar3 = *(byte **)(param_2 + 0x18);
    if ((pbVar3[5] & 1) != 0) goto LAB_140015d2e;
    pbVar1 = pbVar3;
    pbVar3 = *(byte **)(param_2 + 0x10);
  }
  if (((pbVar3 == (byte *)0x0) || ((pbVar3[5] & 1) == 0)) &&
     (puVar2 = FUN_140055ee0(param_1,pbVar1), puVar2 != (undefined8 *)0x0)) {
    return;
  }
LAB_140015d2e:
  FUN_140055ee0(param_1,pbVar3);
  return;
}

