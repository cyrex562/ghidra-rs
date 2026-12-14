
f64 trunc(f64 x)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  
  uVar5 = (uint)((ulonglong)x >> 0x20);
                    /* Unresolved local var: u64 u@[???]
                       Unresolved local var: i32 e@[???]
                       Unresolved local var: u64 m@[???] */
  uVar2 = (uVar5 & 0x7fffffff) >> 0x14;
  if (uVar2 < 0x433) {
    uVar1 = uVar2 - 0x3f3;
    if (uVar2 < 0x3ff) {
      uVar1 = 1;
    }
    uVar4 = 0xffffffff >> (uVar1 & 0x1f);
    uVar3 = -2 << ((uVar1 ^ 0x1f) & 0x1f) | uVar4;
    uVar2 = uVar4;
    if ((uVar1 & 0x20) != 0) {
      uVar2 = 0;
      uVar3 = uVar4;
    }
    if ((uVar3 & SUB84(x,0)) != 0 || (uVar2 & uVar5) != 0) {
      x = (f64)CONCAT44(~uVar2 & uVar5,~uVar3 & SUB84(x,0));
    }
  }
  return x;
}

