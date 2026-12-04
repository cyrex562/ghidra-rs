
void FUN_1400098a0(ulonglong *param_1,undefined2 param_2)

{
  byte bVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  
  bVar1 = (byte)*param_1;
  if ((bVar1 & 1) == 0) {
    uVar3 = 10;
    if (bVar1 != 0x14) {
      uVar2 = (ulonglong)(bVar1 >> 1);
      *(byte *)param_1 = bVar1 + 2;
      uVar3 = (longlong)param_1 + 2;
      goto LAB_14000991a;
    }
LAB_1400098ea:
    uVar2 = uVar3;
    FUN_14000b100(param_1,uVar2,1,uVar2,uVar2,0,0);
  }
  else {
    uVar2 = param_1[1];
    uVar3 = (*param_1 & 0xfffffffffffffffe) - 1;
    if (uVar2 == uVar3) goto LAB_1400098ea;
  }
  uVar3 = param_1[2];
  param_1[1] = uVar2 + 1;
LAB_14000991a:
  *(undefined2 *)(uVar3 + uVar2 * 2) = param_2;
  *(undefined2 *)(uVar3 + 2 + uVar2 * 2) = 0;
  return;
}

