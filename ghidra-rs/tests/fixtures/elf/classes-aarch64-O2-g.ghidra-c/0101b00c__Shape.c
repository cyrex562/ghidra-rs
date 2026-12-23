
/* DWARF original prototype: void ~Shape(Shape * this) */

void __thiscall geo::Shape::~Shape(Shape *this)

{
  code *pcVar1;
  
                    /* WARNING: Does not return */
  pcVar1 = (code *)SoftwareBreakpoint(1,0x101b010);
  (*pcVar1)();
}

