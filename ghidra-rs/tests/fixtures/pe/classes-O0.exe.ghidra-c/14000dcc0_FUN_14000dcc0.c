
void FUN_14000dcc0(byte *param_1,longlong param_2,ulonglong param_3)

{
  byte bVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  longlong lVar4;
  byte *pbVar5;
  ulonglong uVar6;
  
  if (param_3 != 0) {
    bVar1 = *param_1;
    if ((bVar1 & 1) == 0) {
      uVar3 = (ulonglong)(bVar1 >> 1);
      pbVar5 = param_1 + 2;
    }
    else {
      uVar3 = *(ulonglong *)(param_1 + 8);
      pbVar5 = *(byte **)(param_1 + 0x10);
    }
    uVar2 = uVar3 - param_2;
    uVar6 = param_3;
    if (uVar2 < param_3) {
      uVar6 = uVar2;
    }
    if (param_3 < uVar2) {
      FUN_140012980((undefined8 *)(pbVar5 + param_2 * 2),
                    (undefined8 *)(pbVar5 + param_2 * 2 + uVar6 * 2),(uVar2 - uVar6) * 2);
      bVar1 = *param_1;
    }
    lVar4 = uVar3 - uVar6;
    if ((bVar1 & 1) == 0) {
      *param_1 = (char)lVar4 * '\x02';
    }
    else {
      *(longlong *)(param_1 + 8) = lVar4;
    }
    (pbVar5 + lVar4 * 2)[0] = 0;
    (pbVar5 + lVar4 * 2)[1] = 0;
  }
  return;
}

