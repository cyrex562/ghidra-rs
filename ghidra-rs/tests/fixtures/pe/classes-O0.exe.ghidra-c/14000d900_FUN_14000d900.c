
ulonglong * FUN_14000d900(ulonglong *param_1,undefined8 *param_2,ulonglong param_3)

{
  ulonglong uVar1;
  undefined8 *puVar2;
  ulonglong uVar3;
  
  uVar3 = *param_1;
  uVar1 = 10;
  if ((*param_1 & 1) != 0) {
    uVar1 = (uVar3 & 0xfffffffffffffffe) - 1;
  }
  if (param_3 < uVar1 || param_3 - uVar1 == 0) {
    if ((uVar3 & 1) == 0) {
      puVar2 = (undefined8 *)((longlong)param_1 + 2);
    }
    else {
      puVar2 = (undefined8 *)param_1[2];
    }
    FUN_140012980(puVar2,param_2,param_3 * 2);
    if ((*param_1 & 1) == 0) {
      *(char *)param_1 = (char)param_3 * '\x02';
    }
    else {
      param_1[1] = param_3;
    }
    *(undefined2 *)((longlong)puVar2 + param_3 * 2) = 0;
  }
  else {
    if ((uVar3 & 1) == 0) {
      uVar3 = (ulonglong)((uint)(uVar3 >> 1) & 0x7f);
    }
    else {
      uVar3 = param_1[1];
    }
    FUN_14000c040(param_1,uVar1,param_3 - uVar1,uVar3,0,uVar3,param_3,param_2);
  }
  return param_1;
}

