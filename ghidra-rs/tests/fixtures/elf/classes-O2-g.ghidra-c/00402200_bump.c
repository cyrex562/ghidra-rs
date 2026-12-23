
/* WARNING: Struct "Widget": ignoring overlapping field "seed_" */
/* DWARF original prototype: int bump(Widget * this, int by) */

int __thiscall Widget::bump(Widget *this,int by)

{
  int iVar1;
  
  iVar1 = *(int *)&(this->super_Counted).field_0xc + by + (this->super_Counted).count_;
  (this->super_Counted).count_ = iVar1;
  return iVar1;
}

