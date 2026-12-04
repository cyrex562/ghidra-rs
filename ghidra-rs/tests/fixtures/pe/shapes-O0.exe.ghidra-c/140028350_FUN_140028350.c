
longlong FUN_140028350(ulonglong *param_1,ulonglong *param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong local_28 [3];
  
  uVar1 = (longlong)param_1[1] >> 0x3f;
  uVar2 = (longlong)param_2[1] >> 0x3f;
  FUN_140027dd0((*param_1 ^ uVar1) - uVar1,
                ((param_1[1] ^ uVar1) - uVar1) - (ulonglong)((*param_1 ^ uVar1) < uVar1),
                (*param_2 ^ uVar2) - uVar2,
                ((param_2[1] ^ uVar2) - uVar2) - (ulonglong)((*param_2 ^ uVar2) < uVar2),local_28);
  return (local_28[0] ^ uVar1) - uVar1;
}

