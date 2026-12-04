
/* WARNING: Removing unreachable block (ram,0x00404ea6) */
/* int& std::vector<int, std::allocator<int> >::emplace_back<int>(int&&) */

int * __thiscall
std::vector<int,std::allocator<int>>::emplace_back<int>
          (vector<int,std::allocator<int>> *this,int *param_1)

{
  int *piVar1;
  
  if (*(long *)(this + 8) == *(long *)(this + 0x10)) {
    _M_realloc_append<int>(this,param_1);
  }
  else {
    piVar1 = operator_new(4,*(void **)(this + 8));
    *piVar1 = *param_1;
    *(long *)(this + 8) = *(long *)(this + 8) + 4;
  }
  piVar1 = (int *)back(this);
  return piVar1;
}

