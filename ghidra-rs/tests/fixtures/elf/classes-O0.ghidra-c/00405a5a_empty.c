
/* WARNING: Restarted to delay deadcode elimination for space: stack */
/* std::vector<int, std::allocator<int> >::empty() const */

bool __thiscall std::vector<int,std::allocator<int>>::empty(vector<int,std::allocator<int>> *this)

{
  long in_FS_OFFSET;
  long local_30;
  long local_28;
  long *local_20;
  long *local_18;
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
  return local_30 == local_28;
}

