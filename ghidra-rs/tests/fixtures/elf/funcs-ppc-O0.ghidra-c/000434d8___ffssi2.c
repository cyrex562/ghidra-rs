
/* WARNING: Type propagation algorithm not settling */

i32 __ffssi2(i32 a)

{
  bool bVar1;
  bool bVar2;
  uint uVar3;
  uint uVar4;
  
                    /* Unresolved local var: u32 x@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: u32 mask@[???] */
  if (a == 0) {
    return 0;
  }
  if ((a & 0xffffU) == 0) {
    uVar4 = 0x11;
    a = (uint)a >> 0x10;
  }
  else {
    uVar4 = 1;
  }
  if ((a & 0xffU) == 0) {
    uVar4 = uVar4 | 8;
    a = (uint)a >> 8;
  }
  bVar2 = (a & 0xf) != 0;
  if (bVar2) {
    uVar3 = a;
  }
  else {
    uVar4 = uVar4 | 4;
    uVar3 = (uint)a >> 4;
  }
  bVar1 = bVar2 && (a & 3) == 0;
  if ((uVar3 & 3) == 0) {
    uVar4 = uVar4 | 2;
    bVar1 = !bVar2 || (a & 3) == 0;
  }
  if (bVar1) {
    uVar3 = uVar3 >> 2;
  }
  return uVar4 - ((uVar3 | 0xfffffffe) + (uVar3 >> (~uVar3 & 1) & 1));
}

