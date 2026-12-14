
i32 __mulsi3(i32 a,i32 b)

{
  uint uVar1;
  int iVar2;
  
  iVar2 = 0;
  for (; a != 0; a = (uint)a >> 1) {
    uVar1 = -(a & 1U) & b;
    b = b << 1;
    iVar2 = uVar1 + iVar2;
  }
  return iVar2;
}

