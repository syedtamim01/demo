// Enhanced Security Configuration for Adonis Blossom
const SECURITY_CONFIG = {
  SESSION_TIMEOUT: 30 * 60 * 1000, // 30 minutes
  MAX_INPUT_LENGTH: 1000,
  RATE_LIMIT: {
    WINDOW: 60 * 1000, // 1 minute
    MAX_REQUESTS: 10
  },
  ALLOWED_DOMAINS: ['adonisblossom.com', 'localhost'],
  CSP_NONCE: 'adonis-' + Date.now()
};

// Adonis Blossom Application Data
const appData = {
  "company": {
    "name": "Adonis Blossom",
    "tagline": "Building dreams since 2007"
  },
  "metrics": [
    { "label": "COMPLETED PROJECTS", "value": "12+" },
    { "label": "JOINT VENTURES COMPLETED", "value": "10+" },
    { "label": "GREEN BUILDINGS UNDER CONSTRUCTION", "value": "10" },
    { "label": "PROJECTS UNDERWAY", "value": "6+" },
    { "label": "CITIES", "value": "2" },
    { "label": "DECADES OF EXPERIENCE", "value": "5" }
  ],
  "projects": [
    {
      "slug": "breathe",
      "name": "Adonis Breathe",
      "location": "Thakurpukur",
      "price": "45 L onwards",
      "overview": "An exclusive residential project in Thakurpukur, developed by Propertymen & Adonis Projects Pvt Ltd. Enjoy serene living in a pollution-free environment, with thoughtfully designed layouts, modern exteriors, ample natural light, and premium amenities. Experience comfort, elegance, and rejuvenation—every day.",
      "pricing": [{ "type": "2BHK", "price": "35 Lacs onwards" }, { "type": "3BHK", "price": "45 Lacs onwards" }]
    },
    {
      "slug": "aleya",
      "name": "Adonis Aleya",
      "location": "Rajpur – Near Sonarpur Railway Station",
      "price": "22.6 L onwards",
      "overview": "Aleya an exclusive project in Rajpur, Developed by Adonis Projects Private Limited. With its intelligent layout, location in pollution & noise-free environment, host of nest apartments & amenities, beside a children's park.",
      "pricing": [{ "type": "2BHK", "price": "22 Lacs onwards" }, { "type": "3BHK", "price": "27 Lacs onwards" }]
    },
    {
      "slug": "shree-villa",
      "name": "Shree Villa",
      "location": "Near Garia",
      "price": "37 L onwards",
      "overview": "A home where peace is a state of mind! Spacious 2BHK / 3BHK apartments, each apartment gets fresh air from the balcony itself. Well ventilated mostly 3-sides open."
    },
    {
      "slug": "cloud-9",
      "name": "Cloud 9",
      "location": "Kanke Road",
      "price": "TBD",
      "overview": "Cloud 9 is an exclusive project in Kanke Road, developed by Adonis Rosarium LLP."
    }
  ],
  "reviews": [
    {
      "text": "One of the best construction companies in Kolkata today.",
      "author": "Debdeep Sarkar",
      "designation": ""
    },
    {
      "text": "Beautifully decorated. Nice staffs. Working environment is good.",
      "author": "Nitish Kumar",
      "designation": "Government Employee"
    },
    {
      "text": "Most trusted real estate developer in Kolkata.",
      "author": "Chinmay Chittaranjan Das",
      "designation": "Government Employee"
    },
    {
      "text": "Very beautiful building with all latest features.",
      "author": "Jyoti Prakash Mukherjee",
      "designation": "Teacher"
    }
  ],
  "blog": [
    {
      "title": "Indian real estate sector, today, is facing unique challenges due to an acute shortag...",
      "author": "Debdeep Sarkar",
      "date": "26 Nov",
      "excerpt": "Understanding the current challenges and opportunities in India's evolving real estate market."
    },
    {
      "title": "Flats in Kolkata: A Buying Guide for Luxury, Premium, and Budgeted Buyers",
      "author": "Kanchan Ghosh",
      "date": "06 Nov",
      "excerpt": "Complete guide to purchasing residential properties in Kolkata across different budget segments."
    }
  ],
  "benefits": [
    {
      "title": "Trusted Experience",
      "description": "With 5 decades of experience in real estate development, we have completed 12+ projects and established ourselves as one of the most trusted developers in Kolkata."
    },
    {
      "title": "Green Building Focus", 
      "description": "We are committed to sustainable construction with 10 green buildings currently under development, ensuring eco-friendly living spaces."
    },
    {
      "title": "Strategic Locations",
      "description": "Our projects are strategically located in prime areas of Kolkata with excellent connectivity to schools, hospitals, and commercial centers."
    },
    {
      "title": "Quality Construction",
      "description": "We use premium materials and maintain high construction standards, with thoughtful layouts, modern exteriors, and ample natural light in all our projects."
    }
  ]
};

// Enhanced Security: Input Sanitization and Validation
class SecurityManager {
  constructor() {
    this.requestCounts = new Map();
    this.sessionStart = Date.now();
    this.csrfToken = this.generateCSRFToken();
  }

  generateCSRFToken() {
    return 'csrf-' + Math.random().toString(36).substr(2, 9) + '-' + Date.now();
  }

  sanitizeInput(input) {
    if (typeof input !== 'string') return '';
    
    if (input.length > SECURITY_CONFIG.MAX_INPUT_LENGTH) {
      throw new Error('Input exceeds maximum allowed length');
    }
    
    return input
      .replace(/[<>'"&]/g, (match) => {
        const map = {
          '<': '&lt;',
          '>': '&gt;',
          '"': '&quot;',
          "'": '&#x27;',
          '&': '&amp;'
        };
        return map[match];
      })
      .replace(/javascript:/gi, '')
      .replace(/on\w+=/gi, '')
      .replace(/data:/gi, '')
      .trim();
  }

  validateEmail(email) {
    const sanitized = this.sanitizeInput(email);
    const emailRegex = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;
    
    if (!emailRegex.test(sanitized)) return false;
    if (sanitized.length > 254) return false;
    
    const [local, domain] = sanitized.split('@');
    if (local.length > 64) return false;
    
    return true;
  }

  validatePhone(phone) {
    const sanitized = this.sanitizeInput(phone).replace(/[\s\-\(\)]/g, '');
    const phoneRegex = /^[\+]?[1-9][\d]{0,15}$/;
    return phoneRegex.test(sanitized) && sanitized.length >= 10;
  }

  checkRateLimit(identifier) {
    const now = Date.now();
    const userRequests = this.requestCounts.get(identifier) || [];
    
    const validRequests = userRequests.filter(time => 
      now - time < SECURITY_CONFIG.RATE_LIMIT.WINDOW
    );
    
    if (validRequests.length >= SECURITY_CONFIG.RATE_LIMIT.MAX_REQUESTS) {
      throw new Error('Rate limit exceeded. Please try again later.');
    }
    
    validRequests.push(now);
    this.requestCounts.set(identifier, validRequests);
    return true;
  }

  checkSession() {
    const elapsed = Date.now() - this.sessionStart;
    return elapsed < SECURITY_CONFIG.SESSION_TIMEOUT;
  }

  validateFormData(formData) {
    const errors = [];
    const sanitizedData = {};

    try {
      if (!formData.name) {
        errors.push('Name is required');
      } else {
        const name = this.sanitizeInput(formData.name);
        if (name.length < 2 || name.length > 50) {
          errors.push('Name must be between 2 and 50 characters');
        }
        if (!/^[a-zA-Z\s\-']+$/.test(name)) {
          errors.push('Name contains invalid characters');
        }
        sanitizedData.name = name;
      }

      if (!formData.email) {
        errors.push('Email is required');
      } else if (!this.validateEmail(formData.email)) {
        errors.push('Please enter a valid email address');
      } else {
        sanitizedData.email = this.sanitizeInput(formData.email).toLowerCase();
      }

      if (formData.phone) {
        if (!this.validatePhone(formData.phone)) {
          errors.push('Please enter a valid phone number');
        } else {
          sanitizedData.phone = this.sanitizeInput(formData.phone);
        }
      }

      if (formData.project) {
        const validProjects = ['breathe', 'aleya', 'shree-villa', 'cloud-9'];
        if (!validProjects.includes(formData.project)) {
          errors.push('Invalid project selected');
        } else {
          sanitizedData.project = formData.project;
        }
      }

      if (formData.message) {
        const message = this.sanitizeInput(formData.message);
        if (message.length > 500) {
          errors.push('Message must not exceed 500 characters');
        }
        sanitizedData.message = message;
      }

      return { errors, sanitizedData };
    } catch (error) {
      errors.push(error.message);
      return { errors, sanitizedData: {} };
    }
  }
}

// Initialize Security Manager
const securityManager = new SecurityManager();

// DOM utility functions
function createElement(tag, className = '', textContent = '') {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (textContent) element.textContent = textContent;
  return element;
}

function setElementContent(selector, content) {
  const element = document.querySelector(selector);
  if (element) {
    element.textContent = content;
  }
}

// Session Management
class SessionManager {
  constructor() {
    this.startTime = Date.now();
    this.warningShown = false;
    this.timeoutId = null;
    this.init();
  }

  init() {
    this.startSessionTimer();
    this.setupSessionWarning();
  }

  startSessionTimer() {
    setInterval(() => {
      const elapsed = Date.now() - this.startTime;
      const remaining = SECURITY_CONFIG.SESSION_TIMEOUT - elapsed;
      
      if (remaining <= 5 * 60 * 1000 && !this.warningShown) {
        this.showSessionWarning(remaining);
      } else if (remaining <= 0) {
        this.handleSessionExpiry();
      }
    }, 60000);
  }

  setupSessionWarning() {
    const extendButton = document.getElementById('extend-session');
    if (extendButton) {
      extendButton.addEventListener('click', () => {
        this.extendSession();
      });
    }
  }

  showSessionWarning(remaining) {
    this.warningShown = true;
    const warning = document.getElementById('session-warning');
    const countdown = document.getElementById('countdown');
    
    if (warning && countdown) {
      warning.classList.remove('hidden');
      
      const updateCountdown = () => {
        const elapsed = Date.now() - this.startTime;
        const timeLeft = SECURITY_CONFIG.SESSION_TIMEOUT - elapsed;
        
        if (timeLeft <= 0) {
          this.handleSessionExpiry();
          return;
        }
        
        const minutes = Math.floor(timeLeft / 60000);
        const seconds = Math.floor((timeLeft % 60000) / 1000);
        countdown.textContent = `${minutes}:${seconds.toString().padStart(2, '0')}`;
      };
      
      updateCountdown();
      this.timeoutId = setInterval(updateCountdown, 1000);
    }
  }

  extendSession() {
    this.startTime = Date.now();
    this.warningShown = false;
    
    const warning = document.getElementById('session-warning');
    if (warning) {
      warning.classList.add('hidden');
    }
    
    if (this.timeoutId) {
      clearInterval(this.timeoutId);
      this.timeoutId = null;
    }
  }

  handleSessionExpiry() {
    alert('Your session has expired for security reasons. The page will reload.');
    window.location.reload();
  }
}

// Enhanced Navigation
class Navigation {
  constructor() {
    this.header = document.getElementById('header');
    this.navToggle = document.getElementById('nav-toggle');
    this.navMenu = document.getElementById('nav-menu');
    this.navLinks = document.querySelectorAll('.nav__link');
    
    this.init();
  }

  init() {
    this.handleScrollEffect();
    this.handleMobileMenu();
    this.handleSmoothScroll();
    this.handleActiveLink();
  }

  handleScrollEffect() {
    let ticking = false;
    
    const updateHeader = () => {
      const currentScroll = window.pageYOffset;
      
      if (currentScroll > 100) {
        this.header.style.background = 'rgba(235, 227, 218, 0.95)';
        this.header.style.backdropFilter = 'blur(10px)';
      } else {
        this.header.style.background = 'var(--color-surface)';
        this.header.style.backdropFilter = 'none';
      }
      
      ticking = false;
    };
    
    window.addEventListener('scroll', () => {
      if (!ticking) {
        requestAnimationFrame(updateHeader);
        ticking = true;
      }
    });
  }

  handleMobileMenu() {
    if (this.navToggle) {
      this.navToggle.addEventListener('click', (e) => {
        e.preventDefault();
        this.navMenu.classList.toggle('active');
        this.navToggle.classList.toggle('active');
      });
    }
  }

  handleSmoothScroll() {
    this.navLinks.forEach(link => {
      link.addEventListener('click', (e) => {
        e.preventDefault();
        const href = link.getAttribute('href');
        
        if (href && href.startsWith('#')) {
          const targetId = href.substring(1);
          const target = document.getElementById(targetId);
          
          if (target) {
            this.smoothScrollTo(target);
            
            if (this.navMenu.classList.contains('active')) {
              this.navMenu.classList.remove('active');
              this.navToggle.classList.remove('active');
            }
          }
        }
      });
    });
  }

  handleActiveLink() {
    const sections = document.querySelectorAll('section[id]');
    
    let ticking = false;
    
    const updateActiveLink = () => {
      const scrollPos = window.scrollY + 120;
      
      sections.forEach(section => {
        const sectionTop = section.offsetTop;
        const sectionHeight = section.offsetHeight;
        const sectionId = section.getAttribute('id');
        
        if (scrollPos >= sectionTop && scrollPos < sectionTop + sectionHeight) {
          this.navLinks.forEach(link => {
            link.classList.remove('active');
            if (link.getAttribute('href') === `#${sectionId}`) {
              link.classList.add('active');
            }
          });
        }
      });
      
      ticking = false;
    };

    window.addEventListener('scroll', () => {
      if (!ticking) {
        requestAnimationFrame(updateActiveLink);
        ticking = true;
      }
    });
  }

  smoothScrollTo(target) {
    if (target) {
      const headerHeight = 80;
      const targetPosition = target.offsetTop - headerHeight;
      
      window.scrollTo({
        top: targetPosition,
        behavior: 'smooth'
      });
    }
  }
}

// Enhanced Content Renderer
class ContentRenderer {
  constructor() {
    this.init();
  }

  init() {
    this.renderMetrics();
    this.renderProjects();
    this.renderBenefits();
    this.renderTestimonials();
    this.renderBlog();
  }

  renderMetrics() {
    const metricsGrid = document.getElementById('metrics-grid');
    if (!metricsGrid) return;

    metricsGrid.innerHTML = '';
    
    appData.metrics.forEach(metric => {
      const metricCard = createElement('div', 'metric__card');
      
      const value = createElement('span', 'metric__value');
      value.textContent = metric.value;
      
      const label = createElement('span', 'metric__label');
      label.textContent = metric.label;
      
      metricCard.appendChild(value);
      metricCard.appendChild(label);
      
      metricsGrid.appendChild(metricCard);
    });
  }

  renderProjects() {
    const projectsGrid = document.getElementById('projects-grid');
    if (!projectsGrid) return;

    projectsGrid.innerHTML = '';
    
    appData.projects.forEach(project => {
      const projectCard = createElement('div', 'project__card');
      projectCard.setAttribute('data-project-id', project.slug);
      
      const image = createElement('div', 'project__image');
      image.textContent = project.name;
      
      const content = createElement('div', 'project__content');
      
      const name = createElement('h3', 'project__name');
      name.textContent = project.name;
      
      const location = createElement('p', 'project__location');
      location.textContent = project.location;
      
      const price = createElement('p', 'project__price');
      price.textContent = `Starting from ₹${project.price}`;
      
      const overview = createElement('p', 'project__overview');
      overview.textContent = project.overview.substring(0, 120) + '...';
      
      const cta = createElement('button', 'project__cta');
      cta.textContent = 'View Project';
      
      content.appendChild(name);
      content.appendChild(location);
      content.appendChild(price);
      content.appendChild(overview);
      content.appendChild(cta);
      
      projectCard.appendChild(image);
      projectCard.appendChild(content);
      
      projectCard.addEventListener('click', () => {
        this.showProjectDetails(project);
      });
      
      projectsGrid.appendChild(projectCard);
    });
  }

  renderBenefits() {
    const benefitsGrid = document.getElementById('benefits-grid');
    if (!benefitsGrid) return;

    benefitsGrid.innerHTML = '';
    
    appData.benefits.forEach(benefit => {
      const benefitCard = createElement('div', 'benefit__card');
      
      const title = createElement('h3', 'benefit__title');
      title.textContent = benefit.title;
      
      const description = createElement('p', 'benefit__description');
      description.textContent = benefit.description;
      
      benefitCard.appendChild(title);
      benefitCard.appendChild(description);
      
      benefitsGrid.appendChild(benefitCard);
    });
  }

  renderTestimonials() {
    this.currentTestimonial = 0;
    this.updateTestimonial();
    
    // Setup controls
    const prevBtn = document.getElementById('prev-testimonial');
    const nextBtn = document.getElementById('next-testimonial');
    
    if (prevBtn) {
      prevBtn.addEventListener('click', () => {
        this.prevTestimonial();
      });
    }
    
    if (nextBtn) {
      nextBtn.addEventListener('click', () => {
        this.nextTestimonial();
      });
    }
    
    // Auto-rotate testimonials
    setInterval(() => {
      this.nextTestimonial();
    }, 8000);
  }

  updateTestimonial() {
    const testimonial = appData.reviews[this.currentTestimonial];
    
    setElementContent('#testimonial-text', `"${testimonial.text}"`);
    setElementContent('#testimonial-author', testimonial.author);
    setElementContent('#testimonial-designation', testimonial.designation);
  }

  nextTestimonial() {
    this.currentTestimonial = (this.currentTestimonial + 1) % appData.reviews.length;
    this.updateTestimonial();
  }

  prevTestimonial() {
    this.currentTestimonial = this.currentTestimonial === 0 
      ? appData.reviews.length - 1 
      : this.currentTestimonial - 1;
    this.updateTestimonial();
  }

  renderBlog() {
    const blogGrid = document.getElementById('blog-grid');
    if (!blogGrid) return;

    blogGrid.innerHTML = '';
    
    appData.blog.forEach((article, index) => {
      const blogCard = createElement('div', 'blog__card');
      blogCard.setAttribute('data-article-id', index);
      
      const content = createElement('div', 'blog__content');
      
      const meta = createElement('div', 'blog__meta');
      
      const author = createElement('span', 'blog__author');
      author.textContent = article.author;
      
      const date = createElement('span', 'blog__date');
      date.textContent = article.date;
      
      const title = createElement('h3', 'blog__title');
      title.textContent = article.title;
      
      meta.appendChild(author);
      meta.appendChild(date);
      
      content.appendChild(meta);
      content.appendChild(title);
      
      blogCard.appendChild(content);
      
      blogCard.addEventListener('click', () => {
        this.showArticleDetails(article);
      });
      
      blogGrid.appendChild(blogCard);
    });
  }

  showProjectDetails(project) {
    const modal = document.getElementById('enquiry-modal');
    const projectSelect = document.getElementById('project-interest');
    
    if (projectSelect) {
      projectSelect.value = project.slug;
    }
    
    if (modal) {
      modal.classList.remove('hidden');
      document.body.style.overflow = 'hidden';
    }
  }

  showArticleDetails(article) {
    const message = `📰 ${article.title}\n\nAuthor: ${article.author}\nDate: ${article.date}\n\n${article.excerpt || 'Read the full article on our blog for more insights into the real estate market in Kolkata.'}`;
    alert(message);
  }
}

// Enhanced Modal
class Modal {
  constructor() {
    this.modal = document.getElementById('enquiry-modal');
    this.closeBtn = document.getElementById('modal-close');
    this.form = document.getElementById('enquiry-form');
    this.isInitialized = false;
    
    this.init();
  }

  init() {
    if (this.isInitialized) return;
    
    this.setupTriggers();
    this.setupCloseHandlers();
    this.setupFormValidation();
    this.isInitialized = true;
  }

  setupTriggers() {
    // Use event delegation for better reliability
    document.body.addEventListener('click', (e) => {
      const target = e.target;
      
      if (target.matches('.hero__cta') || 
          target.textContent?.trim() === 'ENQUIRE NOW') {
        e.preventDefault();
        e.stopPropagation();
        this.open();
      }
    });
  }

  setupCloseHandlers() {
    if (this.closeBtn) {
      this.closeBtn.addEventListener('click', (e) => {
        e.preventDefault();
        this.close();
      });
    }

    if (this.modal) {
      this.modal.addEventListener('click', (e) => {
        if (e.target === this.modal || e.target.classList.contains('modal__overlay')) {
          this.close();
        }
      });
    }

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && this.modal && !this.modal.classList.contains('hidden')) {
        this.close();
      }
    });
  }

  setupFormValidation() {
    if (this.form) {
      this.form.addEventListener('submit', (e) => {
        e.preventDefault();
        this.handleFormSubmit();
      });
    }
    
    // Setup contact form
    const contactForm = document.getElementById('contact-form');
    if (contactForm) {
      contactForm.addEventListener('submit', (e) => {
        e.preventDefault();
        this.handleContactFormSubmit(contactForm);
      });
    }
  }

  async handleFormSubmit() {
    try {
      const clientId = this.getClientIdentifier();
      securityManager.checkRateLimit(clientId);
      
      const formData = new FormData(this.form);
      const data = {};
      
      for (let [key, value] of formData.entries()) {
        data[key] = value;
      }

      const { errors, sanitizedData } = securityManager.validateFormData(data);
      
      if (errors.length > 0) {
        this.showValidationErrors(errors);
        return;
      }

      await this.submitForm(sanitizedData);
      
    } catch (error) {
      console.error('Form submission error:', error);
      this.showError(error.message || 'An error occurred. Please try again.');
    }
  }

  async handleContactFormSubmit(form) {
    try {
      const clientId = this.getClientIdentifier();
      securityManager.checkRateLimit(clientId);
      
      const formData = new FormData(form);
      const data = {};
      
      for (let [key, value] of formData.entries()) {
        data[key] = value;
      }

      const { errors, sanitizedData } = securityManager.validateFormData(data);
      
      if (errors.length > 0) {
        this.showValidationErrors(errors);
        return;
      }

      await this.submitContactForm(sanitizedData, form);
      
    } catch (error) {
      console.error('Contact form error:', error);
      this.showError(error.message || 'An error occurred. Please try again.');
    }
  }

  async submitForm(data) {
    const submitBtn = this.form.querySelector('button[type="submit"]');
    const originalText = submitBtn.textContent;
    
    try {
      submitBtn.textContent = 'Submitting...';
      submitBtn.disabled = true;

      await new Promise(resolve => setTimeout(resolve, 1500));
      
      const enquiryData = {
        ...data,
        csrfToken: securityManager.csrfToken,
        timestamp: Date.now(),
        source: 'Project Enquiry Modal'
      };
      
      console.log('Property enquiry submitted:', enquiryData);
      
      this.showSuccess('✅ Thank you for your enquiry! Our team will contact you within 24 hours to discuss your property requirements.');
      this.form.reset();
      this.close();
      
    } finally {
      submitBtn.textContent = originalText;
      submitBtn.disabled = false;
    }
  }

  async submitContactForm(data, form) {
    const submitBtn = form.querySelector('button[type="submit"]');
    const originalText = submitBtn.textContent;
    
    try {
      submitBtn.textContent = 'Sending...';
      submitBtn.disabled = true;

      await new Promise(resolve => setTimeout(resolve, 1000));
      
      console.log('Contact enquiry submitted:', data);
      
      this.showSuccess('✅ Enquiry sent successfully! We\'ll get back to you soon with property details and pricing information.');
      form.reset();
      
    } finally {
      submitBtn.textContent = originalText;
      submitBtn.disabled = false;
    }
  }

  showValidationErrors(errors) {
    const message = '❌ Please correct the following errors:\n\n• ' + errors.join('\n• ');
    alert(message);
  }

  showError(message) {
    alert('❌ Error: ' + message);
  }

  showSuccess(message) {
    alert(message);
  }

  getClientIdentifier() {
    let clientId = sessionStorage.getItem('clientId');
    if (!clientId) {
      clientId = 'id-' + Math.random().toString(36).substr(2, 9) + '-' + Date.now();
      sessionStorage.setItem('clientId', clientId);
    }
    return clientId;
  }

  open() {
    if (this.modal) {
      this.modal.classList.remove('hidden');
      document.body.style.overflow = 'hidden';
      
      const firstInput = this.modal.querySelector('input, select, textarea');
      if (firstInput) {
        setTimeout(() => firstInput.focus(), 100);
      }
    }
  }

  close() {
    if (this.modal) {
      this.modal.classList.add('hidden');
      document.body.style.overflow = '';
    }
  }
}

// Hero carousel for projects
class HeroCarousel {
  constructor() {
    this.dots = document.querySelectorAll('.dot');
    this.counter = document.querySelector('.carousel__counter');
    this.heroProject = document.getElementById('hero-project');
    this.currentSlide = 0;
    this.projects = appData.projects;
    
    this.init();
  }

  init() {
    this.dots.forEach((dot, index) => {
      dot.addEventListener('click', (e) => {
        e.preventDefault();
        if (index >= 0 && index < this.projects.length) {
          this.goToSlide(index);
        }
      });
    });

    setInterval(() => {
      this.nextSlide();
    }, 5000);
    
    this.updateCarousel();
  }

  goToSlide(index) {
    if (index >= 0 && index < this.projects.length) {
      this.currentSlide = index;
      this.updateCarousel();
    }
  }

  nextSlide() {
    this.currentSlide = (this.currentSlide + 1) % this.projects.length;
    this.updateCarousel();
  }

  updateCarousel() {
    this.dots.forEach((dot, index) => {
      dot.classList.toggle('active', index === this.currentSlide);
    });
    
    if (this.counter) {
      this.counter.textContent = `${this.currentSlide + 1}/${this.projects.length}`;
    }
    
    if (this.heroProject && this.projects[this.currentSlide]) {
      const project = this.projects[this.currentSlide];
      this.heroProject.innerHTML = `<span>${project.name} - ${project.location}</span>`;
    }
  }
}

// Error Handler
class ErrorHandler {
  constructor() {
    this.setupGlobalErrorHandling();
  }

  setupGlobalErrorHandling() {
    window.addEventListener('error', (event) => {
      this.logError({
        type: 'JavaScript Error',
        message: event.message,
        filename: event.filename,
        lineno: event.lineno,
        colno: event.colno,
        timestamp: new Date().toISOString()
      });
    });

    window.addEventListener('unhandledrejection', (event) => {
      this.logError({
        type: 'Unhandled Promise Rejection',
        reason: event.reason,
        timestamp: new Date().toISOString()
      });
    });
  }

  logError(errorInfo) {
    console.error('Adonis Blossom Application Error:', errorInfo);
  }
}

// Application initialization
class App {
  constructor() {
    this.components = {};
    this.securityChecks();
    this.init();
  }

  securityChecks() {
    if (!securityManager.checkSession()) {
      console.warn('Session security check failed');
    }
    
    this.checkCSP();
    this.checkXSSProtection();
  }

  checkCSP() {
    const metaCSP = document.querySelector('meta[http-equiv="Content-Security-Policy"]');
    if (!metaCSP) {
      console.warn('Content Security Policy not detected');
    }
  }

  checkXSSProtection() {
    const metaXSS = document.querySelector('meta[http-equiv="X-XSS-Protection"]');
    if (!metaXSS) {
      console.warn('XSS Protection header not detected');
    }
  }

  init() {
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', () => {
        this.initializeComponents();
      });
    } else {
      this.initializeComponents();
    }
  }

  initializeComponents() {
    try {
      this.components.errorHandler = new ErrorHandler();
      this.components.sessionManager = new SessionManager();
      this.components.contentRenderer = new ContentRenderer();
      this.components.navigation = new Navigation();
      this.components.heroCarousel = new HeroCarousel();
      this.components.modal = new Modal();
      
      console.log('Adonis Blossom App initialized successfully with enhanced security');
    } catch (error) {
      console.error('Error initializing app:', error);
    }
  }
}

// Start the application
const app = new App();