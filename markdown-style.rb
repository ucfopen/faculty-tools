all

exclude_rule 'first-line-h1'
exclude_rule 'line-length'

rule 'no-duplicate-header', allow_different_nesting: true

rule 'no-trailing-punctuation', :punctuation => '.,;:!'
rule 'ol-prefix', :style => 'ordered'
rule 'ul-indent', :indent => 2
