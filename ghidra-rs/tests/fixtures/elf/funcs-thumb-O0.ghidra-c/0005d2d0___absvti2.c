
void __absvti2(i128 a)

{
  uint uVar1;
  bool bVar2;
  int *piVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint in_stack_00000000;
  uint in_stack_00000004;
  
  piVar3 = (int *)a;
                    /* Unresolved local var: i128 x@[???]
                       Unresolved local var: u128 N@[???] */
  uVar1 = (int)in_stack_00000004 >> 0x1f;
  uVar6 = SUB164((undefined1  [16])a >> 0x40,0) ^ uVar1;
  uVar7 = SUB164((undefined1  [16])a >> 0x60,0) ^ uVar1;
  uVar4 = in_stack_00000000 ^ uVar1;
  bVar2 = uVar7 - uVar1 < (uint)(uVar1 <= uVar6);
  uVar5 = (in_stack_00000004 ^ uVar1) -
          (uVar1 + (uVar4 <= uVar1 && (uint)(uVar1 < uVar7 || bVar2) <= uVar4 - uVar1));
  if (uVar5 < 0x80000000) {
    *piVar3 = uVar6 - uVar1;
    piVar3[1] = uVar7 - (uVar1 + (uVar1 > uVar6));
    piVar3[2] = uVar4 - (uVar1 + (uVar1 >= uVar7 && !bVar2));
  }
  if ((int)uVar5 < 0) {
    software_udf(0xfdee,0x5d314);
    return;
  }
  piVar3[3] = uVar5;
  return;
}

