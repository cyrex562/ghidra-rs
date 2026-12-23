
/* DWARF original prototype: void push_back(vector<int,_std::allocator<int>_> * this,
   value_type.conflict1 * __x) */

void __thiscall
std::vector<int,_std::allocator<int>_>::push_back
          (vector<int,_std::allocator<int>_> *this,value_type_conflict1 *__x)

{
  value_type_conflict1 *__x_local;
  vector<int,_std::allocator<int>_> *this_local;
  
  emplace_back<int>(this);
  return;
}

