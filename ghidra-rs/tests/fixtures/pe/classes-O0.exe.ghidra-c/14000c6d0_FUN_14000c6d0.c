
longlong FUN_14000c6d0(ulonglong *param_1,longlong param_2,undefined2 param_3)

{
  byte bVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  longlong lVar4;
  longlong lVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  
  bVar1 = (byte)*param_1;
  uVar3 = 10;
  if ((bVar1 & 1) == 0) {
    uVar6 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar6 = param_1[1];
    uVar3 = (*param_1 & 0xfffffffffffffffe) - 1;
  }
  uVar7 = (longlong)param_1 + 2;
  uVar2 = param_1[2];
  if ((bVar1 & 1) == 0) {
    uVar2 = uVar7;
  }
  lVar4 = param_2 - uVar2;
  if (uVar3 == uVar6) {
    FUN_14000db10(param_1,uVar6,1,uVar6,lVar4 >> 1,0,1);
    param_1[1] = uVar6 + 1;
    uVar3 = param_1[2];
  }
  else {
    uVar3 = param_1[2];
    if ((*param_1 & 1) == 0) {
      uVar3 = uVar7;
    }
    lVar5 = uVar6 - (lVar4 >> 1);
    if (lVar5 != 0) {
      FUN_140012980((undefined8 *)(uVar3 + lVar4 + 2),(undefined8 *)(uVar3 + lVar4),lVar5 * 2);
    }
  }
  *(undefined2 *)(uVar3 + lVar4) = param_3;
  *(undefined2 *)(uVar3 + 2 + uVar6 * 2) = 0;
  uVar3 = *param_1;
  if ((uVar3 & 1) == 0) {
    *(char *)param_1 = (char)(uVar6 + 1) * '\x02';
  }
  else {
    param_1[1] = uVar6 + 1;
  }
  if ((uVar3 & 1) != 0) {
    uVar7 = param_1[2];
  }
  return lVar4 + uVar7;
}

