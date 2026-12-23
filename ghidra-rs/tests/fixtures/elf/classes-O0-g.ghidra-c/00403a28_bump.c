
/* WARNING: Struct "Widget": ignoring overlapping field "seed_" */
/* DWARF original prototype: int bump(Widget * this, int by) */

int __thiscall Widget::bump(Widget *this,int by)

{
  int iVar1;
  int by_local;
  Widget *this_local;
  
  iVar1 = Counted::bump(&this->super_Counted,by + *(int *)&(this->super_Counted).field_0xc);
  return iVar1;
}

