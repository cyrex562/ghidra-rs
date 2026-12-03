
bool FUN_14001f540(ulonglong *param_1,ulonglong *param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  
  uVar1 = (ulonglong)((ushort)param_1[1] & 0x7fff);
  uVar2 = (ulonglong)((uint)param_2[1] & 0x7fff);
  return (0x7fff < uVar2 || 0x7fff - uVar2 < (ulonglong)(0x8000000000000000 < *param_2)) ||
         (0x7fff < uVar1 || 0x7fff - uVar1 < (ulonglong)(0x8000000000000000 < *param_1));
}

