
/* DWARF original prototype: reference operator[](vector<int,_std::allocator<int>_> * this,
   size_type __n) */

reference __thiscall
std::vector<int,_std::allocator<int>_>::operator[]
          (vector<int,_std::allocator<int>_> *this,size_type __n)

{
  size_type sVar1;
  size_type __n_local;
  vector<int,_std::allocator<int>_> *this_local;
  
  sVar1 = size(this);
  if (sVar1 <= __n) {
    std::__glibcxx_assert_fail
              ("/usr/include/c++/15/bits/stl_vector.h",0x4ef,
               "std::vector<_Tp, _Alloc>::reference std::vector<_Tp, _Alloc>::operator[](size_type) [with _Tp = int; _Alloc = std::allocator<int>; reference = int&; size_type = long unsigned int]"
               ,"__n < this->size()");
  }
  return (reference)
         (*(long *)&(this->super__Vector_base<int,_std::allocator<int>_>)._M_impl + __n * 4);
}

