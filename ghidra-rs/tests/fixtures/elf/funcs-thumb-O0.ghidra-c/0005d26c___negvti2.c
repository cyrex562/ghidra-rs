
void __negvti2(i128 a)

{
  code *pcVar1;
  bool bVar2;
  int *piVar3;
  int iVar4;
  int iVar5;
  int in_stack_00000000;
  int in_stack_00000004;
  
  iVar5 = SUB164((undefined1  [16])a >> 0x60,0);
  iVar4 = SUB164((undefined1  [16])a >> 0x40,0);
  piVar3 = (int *)a;
                    /* Unresolved local var: u128 N@[???]
                       Unresolved local var: i128 min@[???] */
  if ((iVar4 == 0 && in_stack_00000000 == 0) && (iVar5 == 0 && in_stack_00000004 == -0x80000000)) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)software_udf(0xfdee,0x5d2a8);
    (*pcVar1)();
  }
  bVar2 = (uint)-iVar5 < (uint)(iVar4 == 0);
  *piVar3 = -iVar4;
  piVar3[1] = -(iVar5 + (uint)(iVar4 != 0));
  piVar3[2] = -(in_stack_00000000 + (uint)!bVar2);
  piVar3[3] = -(in_stack_00000004 + (uint)((uint)bVar2 <= (uint)-in_stack_00000000));
  return;
}

