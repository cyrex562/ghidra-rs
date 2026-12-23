
/* DWARF original prototype: reference back(vector<int,_std::allocator<int>_> * this) */

reference __thiscall
std::vector<int,_std::allocator<int>_>::back(vector<int,_std::allocator<int>_> *this)

{
  long lVar1;
  bool bVar2;
  iterator iVar3;
  long in_FS_OFFSET;
  vector<int,_std::allocator<int>_> *this_local;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  bVar2 = empty(this);
  if (bVar2) {
    std::__glibcxx_assert_fail
              ("/usr/include/c++/15/bits/stl_vector.h",0x55a,
               "std::vector<_Tp, _Alloc>::reference std::vector<_Tp, _Alloc>::back() [with _Tp = int; _Alloc = std::allocator<int>; reference = int&]"
               ,"!this->empty()");
  }
  iVar3 = end(this);
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar3._M_current + -1;
}

