
longlong FUN_1400346d0(ulonglong *param_1,ulonglong *param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  
  uVar3 = param_1[1];
  uVar1 = param_2[1];
  uVar4 = (longlong)uVar3 >> 0x3f;
  uVar2 = (longlong)uVar1 >> 0x3f;
  uVar2 = FUN_140034210((*param_1 ^ uVar4) - uVar4,
                        ((uVar3 ^ uVar4) - uVar4) - (ulonglong)((*param_1 ^ uVar4) < uVar4),
                        (*param_2 ^ uVar2) - uVar2,
                        ((uVar1 ^ uVar2) - uVar2) - (ulonglong)((*param_2 ^ uVar2) < uVar2),
                        (ulonglong *)0x0);
  uVar3 = (longlong)(uVar1 ^ uVar3) >> 0x3f;
  return (uVar2 ^ uVar3) - uVar3;
}

