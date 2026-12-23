
_IMAGE_SECTION_HEADER * _FindPESection(uchar *param_1,ulong64 param_2)

{
  int iVar1;
  _IMAGE_SECTION_HEADER *p_Var2;
  uint uVar3;
  
  iVar1 = *(int *)(param_1 + 0x3c);
  uVar3 = (uint)*(ushort *)(param_1 + (longlong)iVar1 + 6);
  if (*(ushort *)(param_1 + (longlong)iVar1 + 6) != 0) {
    p_Var2 = (_IMAGE_SECTION_HEADER *)
             (param_1 +
             (ulonglong)*(ushort *)(param_1 + (longlong)iVar1 + 0x14) + (longlong)iVar1 + 0x18);
    do {
      if ((p_Var2->VirtualAddress <= param_2) &&
         (param_2 < (p_Var2->Misc).PhysicalAddress + p_Var2->VirtualAddress)) {
        return p_Var2;
      }
      uVar3 = uVar3 - 1;
      p_Var2 = p_Var2 + 1;
    } while (uVar3 != 0);
  }
  return (_IMAGE_SECTION_HEADER *)0x0;
}

