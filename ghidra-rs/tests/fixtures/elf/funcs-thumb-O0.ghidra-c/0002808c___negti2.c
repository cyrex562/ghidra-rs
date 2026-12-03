
void __negti2(i128 a)

{
  bool bVar1;
  int *piVar2;
  int iVar3;
  int iVar4;
  int in_stack_00000000;
  int in_stack_00000004;
  
  iVar4 = SUB164((undefined1  [16])a >> 0x60,0);
  iVar3 = SUB164((undefined1  [16])a >> 0x40,0);
  piVar2 = (int *)a;
  bVar1 = (uint)-iVar4 < (uint)(iVar3 == 0);
  *piVar2 = -iVar3;
  piVar2[1] = -(iVar4 + (uint)(iVar3 != 0));
  piVar2[2] = -(in_stack_00000000 + (uint)!bVar1);
  piVar2[3] = -(in_stack_00000004 + (uint)((uint)bVar1 <= (uint)-in_stack_00000000));
  return;
}

