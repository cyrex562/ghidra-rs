
/* std::vector<int, std::allocator<int>
   >::emplace_back<int>(int&&)::{lambda()#1}::TEMPNAMEPLACEHOLDERVALUE() const */

void __thiscall
std::vector<int,std::allocator<int>>::emplace_back<int>(int&&)::{lambda()#1}::operator()
          (_lambda___1_ *this)

{
  __emplace_back_assume_capacity_abi_nie220108_<int>
            (*(vector<int,std::allocator<int>> **)(this + 8),*(int **)this);
  **(long **)(this + 0x10) = **(long **)(this + 0x10) + 4;
  return;
}

