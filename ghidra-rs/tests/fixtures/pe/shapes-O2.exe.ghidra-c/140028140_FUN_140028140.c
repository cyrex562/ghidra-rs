
ulonglong FUN_140028140(ulonglong *param_1,ulonglong *param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  
  uVar1 = *param_1 & 0xffffffff;
  uVar2 = *param_2 & 0xffffffff;
  uVar3 = uVar2 * uVar1;
  return uVar1 * (*param_2 >> 0x20) + (uVar2 * (*param_1 >> 0x20) + (uVar3 >> 0x20) & 0xffffffff) <<
         0x20 | uVar3 & 0xffffffff;
}

