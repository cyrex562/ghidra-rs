
/* std::vector<int, std::allocator<int>
   >::_ConstructTransaction::~_ConstructTransaction[abi:nie220108]() */

void __thiscall
std::vector<int,std::allocator<int>>::_ConstructTransaction::~_ConstructTransaction_abi_nie220108_
          (_ConstructTransaction *this)

{
  *(undefined8 *)(*(long *)this + 8) = *(undefined8 *)(this + 8);
  if (*(long *)(this + 8) != *(long *)(this + 0x10)) {
    __annotate_shrink_abi_nie220108_
              (*(vector<int,std::allocator<int>> **)this,
               (*(long *)(this + 0x10) - **(long **)this) / 4);
  }
  return;
}

