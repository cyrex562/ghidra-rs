
void FUN_1400043e0(undefined8 *param_1,longlong param_2)

{
  undefined8 uVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  
  uVar1 = *param_1;
  uVar2 = param_1[1];
  uVar3 = param_1[2];
  uVar4 = FUN_140004360(param_2);
  uVar5 = FUN_1400044f0(param_2);
  uVar6 = FUN_140004510(param_2);
  *param_1 = uVar4;
  param_1[1] = uVar5;
  param_1[2] = uVar6;
  FUN_140004140(param_2,uVar1,uVar2);
  FUN_140004530(param_2,uVar3);
  return;
}

