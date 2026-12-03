
int FUN_1400283a0(ulonglong *param_1,ulonglong *param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  
  uVar1 = param_1[1];
  uVar2 = param_2[1];
  uVar3 = (ulonglong)(*param_1 < *param_2);
  uVar4 = (ulonglong)(*param_2 < *param_1);
  return (char)(((SBORROW8(uVar2,uVar1) != SBORROW8(uVar2 - uVar1,uVar4)) !=
                (longlong)((uVar2 - uVar1) - uVar4) < 0) -
               ((SBORROW8(uVar1,uVar2) != SBORROW8(uVar1 - uVar2,uVar3)) !=
               (longlong)((uVar1 - uVar2) - uVar3) < 0)) + 1;
}

