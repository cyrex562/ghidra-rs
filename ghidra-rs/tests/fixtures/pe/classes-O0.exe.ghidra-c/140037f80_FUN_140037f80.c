
int FUN_140037f80(ulonglong *param_1,ulonglong *param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  
  uVar1 = param_1[1];
  uVar2 = param_2[1];
  return (char)((uVar2 < uVar1 || uVar2 - uVar1 < (ulonglong)(*param_2 < *param_1)) -
               (uVar1 < uVar2 || uVar1 - uVar2 < (ulonglong)(*param_1 < *param_2))) + 1;
}

