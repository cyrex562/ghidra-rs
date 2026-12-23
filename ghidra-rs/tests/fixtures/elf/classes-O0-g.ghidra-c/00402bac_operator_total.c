
int operator_total(int argc)

{
  bool bVar1;
  int iVar2;
  int iVar3;
  long in_FS_OFFSET;
  int argc_local;
  int r;
  Vec2 a;
  Vec2 b;
  Vec2 c;
  Vec2 local_28;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  Vec2::Vec2(&a,argc,2);
  Vec2::Vec2(&b,3,argc + 4);
  c = Vec2::operator+(&a,&b);
  iVar2 = Vec2::operator[](&c,0);
  iVar3 = Vec2::operator[](&c,1);
  r = iVar3 + iVar2 * 10;
  Vec2::Vec2(&local_28,argc + 3,argc + 6);
  bVar1 = Vec2::operator==(&c,&local_28);
  if (bVar1) {
    r = r + 1000;
  }
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return r;
}

