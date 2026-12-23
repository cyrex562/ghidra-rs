
/* WARNING: Control flow encountered bad instruction data */
/* WARNING: Switch with 1 destination removed at 0x00028cdc : 2 cases all go to same destination */
/* DWARF original prototype: Node *
   parseTemplateArg(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * this) */

Node * __thiscall
anon_unknown.dwarf_3519::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::parseTemplateArg(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                   *this)

{
  Node *pNVar1;
  uint uVar2;
  
  if ((this->Last != this->First) &&
     (uVar2 = (uint)(byte)*this->First, (uVar2 - 0x4a >> 1 | uVar2 << 0x1f) < 8)) {
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
  pNVar1 = parseType(this);
  return pNVar1;
}

