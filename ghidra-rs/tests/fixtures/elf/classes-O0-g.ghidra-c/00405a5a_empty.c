
/* WARNING: Restarted to delay deadcode elimination for space: stack */
/* DWARF original prototype: bool empty(vector<int,_std::allocator<int>_> * this) */

bool __thiscall
std::vector<int,_std::allocator<int>_>::empty(vector<int,_std::allocator<int>_> *this)

{
  long in_FS_OFFSET;
  vector<int,_std::allocator<int>_> *this_local;
  const_iterator local_30;
  const_iterator local_28;
  const_iterator *local_20;
  const_iterator *local_18;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  local_28 = end(this);
  local_30 = begin(this);
  local_20 = &local_30;
  local_18 = &local_28;
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return local_30._M_current == local_28._M_current;
}

