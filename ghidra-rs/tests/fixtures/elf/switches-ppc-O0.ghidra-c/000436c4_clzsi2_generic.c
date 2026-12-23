
/* WARNING: Removing unreachable block (ram,0x00043774) */

i32 clzsi2_generic(i32 a)

{
  ulonglong uVar1;
  uint uVar2;
  ulonglong uVar3;
  int iVar4;
  int iVar5;
  
  uVar3 = (ulonglong)(uint)a;
                    /* Unresolved local var: u32 x@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: u32 y@[???] */
  if ((ulonglong)((uint)a >> 0x10) == 0) {
    iVar4 = 0x20;
    uVar2 = (uint)a >> 8;
  }
  else {
    iVar4 = 0x10;
    uVar2 = (uint)a >> 0x18;
    uVar3 = (ulonglong)((uint)a >> 0x10);
  }
  uVar1 = (ulonglong)uVar2;
  if (uVar1 == 0) {
    uVar1 = uVar3;
  }
  else {
    iVar4 = iVar4 + -8;
  }
  if (uVar1 >> 4 != 0) {
    iVar4 = iVar4 + -4;
    uVar1 = uVar1 >> 4;
  }
  uVar3 = uVar1 >> 2;
  if (uVar3 == 0) {
    uVar3 = uVar1;
  }
  else {
    iVar4 = iVar4 + -2;
  }
  uVar1 = uVar3 >> 1;
  iVar5 = (int)uVar1;
  if (uVar1 == 0) {
    iVar5 = (int)uVar3;
  }
  return (iVar4 + ((uVar1 == 0) - 1)) - iVar5;
}

