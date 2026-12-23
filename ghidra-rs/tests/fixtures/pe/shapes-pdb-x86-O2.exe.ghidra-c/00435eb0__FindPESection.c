
_IMAGE_SECTION_HEADER * __cdecl _FindPESection(uchar *param_1,ulong param_2)

{
  int iVar1;
  uint uVar2;
  _IMAGE_SECTION_HEADER *p_Var3;
  
  iVar1 = *(int *)(param_1 + 0x3c);
  uVar2 = (uint)*(ushort *)(param_1 + iVar1 + 6);
  if (uVar2 != 0) {
    p_Var3 = (_IMAGE_SECTION_HEADER *)
             (param_1 + (uint)*(ushort *)(param_1 + iVar1 + 0x14) + iVar1 + 0x18);
    do {
      if ((p_Var3->VirtualAddress <= param_2) &&
         (param_2 < p_Var3->VirtualAddress + (p_Var3->Misc).PhysicalAddress)) {
        return p_Var3;
      }
      p_Var3 = p_Var3 + 1;
      uVar2 = uVar2 - 1;
    } while (uVar2 != 0);
  }
  return (_IMAGE_SECTION_HEADER *)0x0;
}

