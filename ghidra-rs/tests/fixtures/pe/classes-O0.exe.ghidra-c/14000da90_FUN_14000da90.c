
ulonglong * FUN_14000da90(ulonglong *param_1,undefined8 *param_2,ulonglong param_3)

{
  ulonglong uVar1;
  
  if (param_3 < 0xb) {
    *(char *)param_1 = (char)param_3 * '\x02';
    FUN_140012980((undefined8 *)((longlong)param_1 + 2),param_2,param_3 * 2);
    *(undefined2 *)((longlong)param_1 + param_3 * 2 + 2) = 0;
  }
  else {
    uVar1 = (ulonglong)(byte)((byte)*param_1 >> 1);
    FUN_14000c040(param_1,10,param_3 - 10,uVar1,0,uVar1,param_3,param_2);
  }
  return param_1;
}

