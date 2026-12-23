
/* DWARF original prototype: Vec2 operator+(Vec2 * this, Vec2 * o) */

Vec2 __thiscall Vec2::operator+(Vec2 *this,Vec2 *o)

{
  long in_FS_OFFSET;
  Vec2 *o_local;
  Vec2 *this_local;
  Vec2 local_18;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  Vec2(&local_18,this->x + o->x,this->y + o->y);
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return local_18;
}

