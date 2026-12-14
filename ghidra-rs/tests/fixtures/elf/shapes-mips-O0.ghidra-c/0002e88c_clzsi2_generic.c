
i32 clzsi2_generic(i32 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  int iVar6;
  uint uVar7;
  
                    /* Unresolved local var: u32 x@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: u32 y@[???] */
  uVar1 = (uint)a >> 0x10;
  uVar2 = uVar1;
  if (uVar1 == 0) {
    uVar2 = a;
  }
  uVar5 = uVar2 >> 8;
  uVar7 = uVar5;
  if (uVar5 == 0) {
    uVar7 = uVar2;
  }
  uVar3 = uVar7 >> 4;
  uVar2 = uVar3;
  if (uVar3 == 0) {
    uVar2 = uVar7;
  }
  iVar6 = 0x10;
  uVar7 = uVar2 >> 2;
  if (uVar1 == 0) {
    iVar6 = 0x20;
  }
  uVar1 = uVar7;
  if (uVar7 == 0) {
    uVar1 = uVar2;
  }
  iVar4 = iVar6 + -8;
  if (uVar5 == 0) {
    iVar4 = iVar6;
  }
  uVar2 = uVar1 >> 1;
  if (uVar2 != 0) {
    uVar1 = uVar2;
  }
  iVar6 = iVar4 + -4;
  if (uVar3 == 0) {
    iVar6 = iVar4;
  }
  iVar4 = iVar6 + -2;
  if (uVar7 == 0) {
    iVar4 = iVar6;
  }
  return (iVar4 - (uint)(uVar2 != 0)) - uVar1;
}

