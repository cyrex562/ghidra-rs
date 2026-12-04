
/* Pair::total() const */

int __thiscall Pair::total(Pair *this)

{
  int iVar1;
  int iVar2;
  
  iVar1 = geo::Rect::area((Rect *)this);
  iVar2 = geo::Circle::area((Circle *)(this + 0x18));
  return iVar2 + iVar1;
}

