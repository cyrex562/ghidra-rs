
i32 __cmpti2(i128 a)

{
  bool bVar1;
  bool bVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  uint in_stack_00000000;
  uint in_stack_00000004;
  uint in_stack_00000008;
  int in_stack_0000000c;
  
  iVar5 = SUB164((undefined1  [16])a >> 0x60,0);
  uVar4 = SUB164((undefined1  [16])a >> 0x40,0);
  uVar3 = SUB164((undefined1  [16])a >> 0x20,0);
  bVar1 = (uint)(in_stack_00000004 < uVar3 ||
                uVar3 - in_stack_00000004 < (uint)(in_stack_00000000 <= (uint)a)) <=
          uVar4 - in_stack_00000008;
  bVar2 = (uint)(uVar3 < in_stack_00000004 ||
                in_stack_00000004 - uVar3 < (uint)((uint)a <= in_stack_00000000)) <=
          in_stack_00000008 - uVar4;
  return ((uint)((int)(in_stack_0000000c - (iVar5 + (uint)(in_stack_00000008 <= uVar4 && bVar2))) <
                 0 != (SBORROW4(in_stack_0000000c,iVar5) !=
                      SBORROW4(in_stack_0000000c - iVar5,(uint)(in_stack_00000008 <= uVar4 && bVar2)
                              ))) -
         (uint)((int)(iVar5 - (in_stack_0000000c + (uint)(uVar4 <= in_stack_00000008 && bVar1))) < 0
               != (SBORROW4(iVar5,in_stack_0000000c) !=
                  SBORROW4(iVar5 - in_stack_0000000c,(uint)(uVar4 <= in_stack_00000008 && bVar1)))))
         + 1;
}

